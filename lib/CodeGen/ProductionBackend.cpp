// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/ProductionBackend.h"

#include "lions/Basic/DebugPrintABI.h"
#include "lions/Basic/GoPanicABI.h"
#include "lions/CodeGen/GCMetadata.h"

#include "RuntimeABIConstants.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_os_ostream.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <functional>
#include <iomanip>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <system_error>
#include <utility>

namespace lions::codegen::production {
namespace {

BackendStatus failure(BackendErrorCode code, std::string message) {
  return BackendStatus::failure(BackendError{code, std::move(message)});
}

template <typename Value>
BackendResult<Value> failureResult(BackendErrorCode code, std::string message) {
  return BackendResult<Value>::failure(BackendError{code, std::move(message)});
}

void initializeTargets() {
  static std::once_flag initialized;
  std::call_once(initialized, [] {
    llvm::InitializeAllTargetInfos();
    llvm::InitializeAllTargets();
    llvm::InitializeAllTargetMCs();
    llvm::InitializeAllAsmPrinters();
    llvm::InitializeAllAsmParsers();
  });
}

llvm::CodeGenOptLevel codeGenLevel(BackendOptimization level) {
  switch (level) {
  case BackendOptimization::O0:
    return llvm::CodeGenOptLevel::None;
  case BackendOptimization::O1:
    return llvm::CodeGenOptLevel::Less;
  case BackendOptimization::O2:
    return llvm::CodeGenOptLevel::Default;
  case BackendOptimization::O3:
    return llvm::CodeGenOptLevel::Aggressive;
  }
  return llvm::CodeGenOptLevel::None;
}

llvm::OptimizationLevel optimizationLevel(BackendOptimization level) {
  switch (level) {
  case BackendOptimization::O0:
    return llvm::OptimizationLevel::O0;
  case BackendOptimization::O1:
    return llvm::OptimizationLevel::O1;
  case BackendOptimization::O2:
    return llvm::OptimizationLevel::O2;
  case BackendOptimization::O3:
    return llvm::OptimizationLevel::O3;
  }
  return llvm::OptimizationLevel::O0;
}

struct MachineResult final {
  TargetInfo info;
  std::unique_ptr<llvm::TargetMachine> machine;
};

BackendResult<MachineResult> createMachine(std::string_view requested,
                                           BackendOptimization optimization,
                                           bool position_independent) {
  initializeTargets();
  if (requested.empty()) {
    return failureResult<MachineResult>(BackendErrorCode::TargetUnavailable,
                                        "target triple is empty");
  }
  const llvm::Triple triple(llvm::Triple::normalize(requested));
  std::string lookup_error;
  const llvm::Target *target = llvm::TargetRegistry::lookupTarget(triple, lookup_error);
  if (target == nullptr) {
    return failureResult<MachineResult>(BackendErrorCode::TargetUnavailable,
                                        "LLVM target lookup failed for '" + std::string(requested) +
                                            "': " + lookup_error);
  }
  llvm::TargetOptions target_options;
  std::unique_ptr<llvm::TargetMachine> machine(target->createTargetMachine(
      triple, "generic", "", target_options,
      position_independent ? std::optional<llvm::Reloc::Model>(llvm::Reloc::PIC_)
                           : std::optional<llvm::Reloc::Model>(llvm::Reloc::Static),
      std::nullopt, codeGenLevel(optimization)));
  if (machine == nullptr) {
    return failureResult<MachineResult>(BackendErrorCode::TargetUnavailable,
                                        "LLVM could not create TargetMachine for '" + triple.str() +
                                            "'");
  }
  const llvm::DataLayout layout = machine->createDataLayout();
  TargetInfo info;
  info.triple = triple.str();
  info.data_layout = layout.getStringRepresentation();
  info.endianness = layout.isLittleEndian() ? Endianness::Little : Endianness::Big;
  switch (triple.getObjectFormat()) {
  case llvm::Triple::ELF:
    info.object_format = ObjectFormat::ELF;
    break;
  case llvm::Triple::MachO:
    info.object_format = ObjectFormat::MachO;
    break;
  case llvm::Triple::COFF:
    info.object_format = ObjectFormat::COFF;
    break;
  default:
    info.object_format = ObjectFormat::Unknown;
    break;
  }
  info.pointer_bits = layout.getPointerSizeInBits();
  info.pointer_alignment = layout.getPointerABIAlignment(0).value();
  info.stack_alignment = layout.getStackAlignment().valueOrOne().value();
  info.native_integer_bits = layout.fitsInLegalInteger(64) ? 64U : 32U;
  return BackendResult<MachineResult>::success(MachineResult{std::move(info), std::move(machine)});
}

std::uint64_t alignTo(std::uint64_t value, std::uint32_t alignment) {
  const std::uint64_t mask = static_cast<std::uint64_t>(alignment - 1U);
  return (value + mask) & ~mask;
}

FieldLayout scalarLayout(const TargetInfo &target, mir::core::TypeShape shape) {
  switch (shape) {
  case mir::core::TypeShape::Bool:
    return FieldLayout{0, 1, 1, false};
  case mir::core::TypeShape::Int:
    return FieldLayout{0, 8, 8, false};
  case mir::core::TypeShape::String:
    return FieldLayout{0, 2U * (target.pointer_bits / 8U), target.pointer_alignment, true};
  case mir::core::TypeShape::Slice:
    return FieldLayout{0, 3U * (target.pointer_bits / 8U), target.pointer_alignment, true};
  case mir::core::TypeShape::Map:
  case mir::core::TypeShape::Pointer:
  case mir::core::TypeShape::UnsafePointer:
    return FieldLayout{0, target.pointer_bits / 8U, target.pointer_alignment, true};
  case mir::core::TypeShape::Interface:
    return FieldLayout{0, 2U * (target.pointer_bits / 8U), target.pointer_alignment, true};
  case mir::core::TypeShape::Void:
    return FieldLayout{0, 0, 1, false};
  case mir::core::TypeShape::Tuple:
  case mir::core::TypeShape::Array:
  case mir::core::TypeShape::Aggregate:
  case mir::core::TypeShape::Invalid:
    return FieldLayout{};
  }
  return FieldLayout{};
}

llvm::Type *layoutType(llvm::LLVMContext &context, mir::core::TypeShape shape) {
  switch (shape) {
  case mir::core::TypeShape::Bool:
    return llvm::Type::getInt1Ty(context);
  case mir::core::TypeShape::Int:
    return llvm::Type::getInt64Ty(context);
  case mir::core::TypeShape::String:
    return llvm::StructType::get(
        context, {llvm::PointerType::get(context, 0), llvm::Type::getInt64Ty(context)});
  case mir::core::TypeShape::Slice:
    return llvm::StructType::get(context, {llvm::PointerType::get(context, 0),
                                           llvm::Type::getInt64Ty(context),
                                           llvm::Type::getInt64Ty(context)});
  case mir::core::TypeShape::Map:
  case mir::core::TypeShape::Pointer:
  case mir::core::TypeShape::UnsafePointer:
    return llvm::PointerType::get(context, 0);
  case mir::core::TypeShape::Interface:
    return llvm::StructType::get(
        context, {llvm::PointerType::get(context, 0), llvm::PointerType::get(context, 0)});
  case mir::core::TypeShape::Void:
    return llvm::Type::getVoidTy(context);
  case mir::core::TypeShape::Tuple:
  case mir::core::TypeShape::Array:
  case mir::core::TypeShape::Aggregate:
  case mir::core::TypeShape::Invalid:
    return nullptr;
  }
  return nullptr;
}

std::string runtimeSymbol(mir::core::RuntimeOp operation) {
  using mir::core::RuntimeOp;
  switch (operation) {
  case RuntimeOp::Allocate:
    return "lions.rt.v0.allocate";
  case RuntimeOp::TypedCopy:
    return "lions.rt.v0.typed_copy";
  case RuntimeOp::MapLookup:
    return "lions.rt.v0.map_lookup";
  case RuntimeOp::MapInsert:
    return "lions.rt.v0.map_insert";
  case RuntimeOp::MapIter:
    return "lions.rt.v0.map_iter";
  case RuntimeOp::InterfaceBox:
    return "lions.rt.v0.interface_box";
  case RuntimeOp::InterfaceAssert:
    return "lions.rt.v0.interface_assert";
  case RuntimeOp::MakeClosure:
    return "lions.rt.v0.make_closure";
  case RuntimeOp::IndirectCall:
    return "lions.rt.v0.indirect_call";
  case RuntimeOp::RegisterDefer:
    return "lions.rt.v0.register_defer";
  case RuntimeOp::RunDefers:
    return "lions.rt.v0.run_defers";
  case RuntimeOp::BeginPanic:
    return "lions.rt.v0.begin_panic";
  case RuntimeOp::Recover:
    return "lions.rt.v0.recover";
  case RuntimeOp::Spawn:
    return "lions.rt.v0.spawn";
  case RuntimeOp::ChannelSend:
    return runtime::channelabi::sendProviderSymbolV1;
  case RuntimeOp::ChannelReceive:
    return runtime::channelabi::receiveProviderSymbolV1;
  case RuntimeOp::ChannelClose:
    return runtime::channelabi::closeProviderSymbolV1;
  case RuntimeOp::Select:
    return "lions.rt.v0.select";
  case RuntimeOp::SafepointPoll:
    return "lions.rt.v0.safepoint_poll";
  case RuntimeOp::ForeignCall:
    return "lions.rt.v0.foreign_call";
  case RuntimeOp::RangeNext:
    return "lions.rt.v0.range_next";
  case RuntimeOp::MapMake:
    return runtime::mapabi::makeProviderSymbolV1;
  case RuntimeOp::MapLength:
    return runtime::mapabi::lengthProviderSymbolV2;
  case RuntimeOp::MapDelete:
    return "lions.rt.v1.map_delete";
  case RuntimeOp::MapClear:
    return "lions.rt.v1.map_clear";
  case RuntimeOp::SliceClear:
    return "lions.rt.v1.slice_clear";
  case RuntimeOp::ChannelMake:
    return runtime::channelabi::makeProviderSymbolV1;
  case RuntimeOp::ChannelLength:
    return runtime::channelabi::lengthProviderSymbolV1;
  case RuntimeOp::ChannelCapacity:
    return runtime::channelabi::capacityProviderSymbolV1;
  case RuntimeOp::SliceCopy:
    return runtime::sliceabi::copyProviderSymbolV1;
  case RuntimeOp::MapRangeNext:
    return runtime::mapabi::rangeNextProviderSymbolV2;
  case RuntimeOp::ChannelSelect:
    return runtime::channelabi::selectProviderSymbolV1;
  case RuntimeOp::ChannelMakeManaged:
    return runtime::channelabi::makeProviderSymbolV2;
  case RuntimeOp::MapMakeManaged:
    return runtime::mapabi::makeProviderSymbolV2;
  case RuntimeOp::MapMakeManagedHint:
    return runtime::mapabi::makeProviderSymbolV3;
  }
  return "lions.rt.v0.unknown";
}

bool statusReturning(mir::core::RuntimeOp operation, mir::core::EffectSet effects) noexcept {
  return effects.contains(mir::core::Effect::MayPanic) ||
         operation == mir::core::RuntimeOp::Select ||
         operation == mir::core::RuntimeOp::RangeNext ||
         operation == mir::core::RuntimeOp::ForeignCall;
}

std::string mangleBody(std::string_view stable_name) {
  constexpr std::string_view hexadecimal = "0123456789ABCDEF";
  std::string result = "lions$";
  for (const unsigned char character : stable_name) {
    if (std::isalnum(character) != 0 || character == '_') {
      result.push_back(static_cast<char>(character));
      continue;
    }
    result.push_back('$');
    result.push_back(hexadecimal[character >> 4U]);
    result.push_back(hexadecimal[character & 0x0fU]);
  }
  return result;
}

std::uint64_t stableTypeHash(std::string_view identity) noexcept {
  std::uint64_t hash = 1469598103934665603ULL;
  for (const unsigned char byte : identity) {
    hash ^= byte;
    hash *= 1099511628211ULL;
  }
  return hash == 0U ? 1U : hash;
}

bool knownPointerFree(const mir::core::TypeRef &type, std::size_t depth = 0U) noexcept {
  if (depth > 64U)
    return false;
  switch (type.shape) {
  case mir::core::TypeShape::Bool:
  case mir::core::TypeShape::Int:
    return true;
  case mir::core::TypeShape::Array:
    if (!type.element_types.empty())
      return knownPointerFree(type.element_types.front(), depth + 1U);
    return type.element_shape == mir::core::TypeShape::Bool ||
           type.element_shape == mir::core::TypeShape::Int;
  case mir::core::TypeShape::Aggregate:
    return !type.field_types.empty() &&
           std::all_of(type.field_types.begin(), type.field_types.end(),
                       [&](const mir::core::TypeRef &field) {
                         return knownPointerFree(field, depth + 1U);
                       });
  case mir::core::TypeShape::Invalid:
  case mir::core::TypeShape::Void:
  case mir::core::TypeShape::String:
  case mir::core::TypeShape::Slice:
  case mir::core::TypeShape::Map:
  case mir::core::TypeShape::Pointer:
  case mir::core::TypeShape::Interface:
  case mir::core::TypeShape::Tuple:
  case mir::core::TypeShape::UnsafePointer:
    return false;
  }
  return false;
}

} // namespace

BackendResult<TargetInfo> TargetInspector::inspect(std::string_view triple) {
  auto machine = createMachine(triple, BackendOptimization::O0, true);
  if (!machine) {
    return BackendResult<TargetInfo>::failure(machine.error());
  }
  return BackendResult<TargetInfo>::success(std::move(machine).value().info);
}

BackendResult<TypeLayout> LayoutEngine::layout(const TargetInfo &target,
                                               const LayoutRequest &request) {
  if (target.pointer_bits == 0 || target.pointer_alignment == 0) {
    return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                     "layout requires a valid target description");
  }
  TypeLayout result;
  std::vector<mir::core::TypeShape> fields;
  switch (request.kind) {
  case LayoutKind::Scalar:
  case LayoutKind::Pointer: {
    FieldLayout scalar = scalarLayout(target, request.scalar);
    if (scalar.alignment == 0) {
      return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                       "scalar layout request has no concrete shape");
    }
    result.size = scalar.size;
    result.alignment = scalar.alignment;
    result.fields.push_back(scalar);
    break;
  }
  case LayoutKind::Array: {
    FieldLayout element = scalarLayout(target, request.scalar);
    if (element.alignment == 0 || request.element_count == 0) {
      return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                       "array layout requires an element and positive count");
    }
    result.alignment = element.alignment;
    for (std::uint64_t index = 0; index < request.element_count; ++index) {
      FieldLayout field = element;
      field.offset = index * alignTo(element.size, element.alignment);
      result.fields.push_back(field);
    }
    result.size = request.element_count * alignTo(element.size, element.alignment);
    break;
  }
  case LayoutKind::Struct:
  case LayoutKind::Tuple:
    fields = request.fields;
    break;
  case LayoutKind::SliceShell:
    fields = {mir::core::TypeShape::Pointer, mir::core::TypeShape::Int, mir::core::TypeShape::Int};
    break;
  case LayoutKind::StringShell:
    fields = {mir::core::TypeShape::Pointer, mir::core::TypeShape::Int};
    break;
  case LayoutKind::ClosureShell:
    fields = {mir::core::TypeShape::Pointer, mir::core::TypeShape::Pointer};
    break;
  }
  if (!fields.empty()) {
    std::uint64_t cursor = 0;
    std::uint32_t maximum_alignment = 1;
    for (mir::core::TypeShape shape : fields) {
      FieldLayout field = scalarLayout(target, shape);
      if (field.alignment == 0) {
        return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                         "aggregate field has no concrete layout");
      }
      cursor = alignTo(cursor, field.alignment);
      field.offset = cursor;
      cursor += field.size;
      maximum_alignment = std::max(maximum_alignment, field.alignment);
      result.fields.push_back(field);
    }
    result.alignment = maximum_alignment;
    result.size = alignTo(cursor, maximum_alignment);
  }
  const std::uint64_t pointer_bytes = target.pointer_bits / 8U;
  const std::size_t words =
      pointer_bytes == 0
          ? 0
          : static_cast<std::size_t>((result.size + pointer_bytes - 1U) / pointer_bytes);
  result.pointer_bitmap.assign(words, 0);
  for (const FieldLayout &field : result.fields) {
    if (field.contains_pointer && pointer_bytes != 0) {
      result.pointer_bitmap[static_cast<std::size_t>(field.offset / pointer_bytes)] = 1;
    }
  }

  auto parsed_layout = llvm::DataLayout::parse(target.data_layout);
  if (!parsed_layout) {
    return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                     "target DataLayout cannot be parsed: " +
                                         llvm::toString(parsed_layout.takeError()));
  }
  llvm::DataLayout llvm_layout = std::move(*parsed_layout);
  llvm::LLVMContext context;
  if (request.kind == LayoutKind::Scalar || request.kind == LayoutKind::Pointer) {
    llvm::Type *type = layoutType(context, request.scalar);
    if (type != nullptr && !type->isVoidTy() &&
        (llvm_layout.getTypeAllocSize(type).getFixedValue() != result.size ||
         llvm_layout.getABITypeAlign(type).value() != result.alignment)) {
      return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                       "Lions scalar layout disagrees with LLVM DataLayout");
    }
  } else if (request.kind == LayoutKind::Array) {
    llvm::Type *element = layoutType(context, request.scalar);
    auto *array = llvm::ArrayType::get(element, request.element_count);
    if (llvm_layout.getTypeAllocSize(array).getFixedValue() != result.size ||
        llvm_layout.getABITypeAlign(array).value() != result.alignment) {
      return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                       "Lions array layout disagrees with LLVM DataLayout");
    }
  } else {
    std::vector<llvm::Type *> llvm_fields;
    llvm_fields.reserve(fields.size());
    for (mir::core::TypeShape shape : fields) {
      llvm_fields.push_back(layoutType(context, shape));
    }
    auto *structure = llvm::StructType::get(context, llvm_fields);
    const llvm::StructLayout *structure_layout = llvm_layout.getStructLayout(structure);
    bool matches = structure_layout->getSizeInBytes() == result.size &&
                   structure_layout->getAlignment().value() == result.alignment;
    for (std::size_t index = 0; matches && index < result.fields.size(); ++index) {
      matches = structure_layout->getElementOffset(index) == result.fields[index].offset;
    }
    if (!matches) {
      return failureResult<TypeLayout>(BackendErrorCode::InvalidLayout,
                                       "Lions aggregate layout disagrees with LLVM StructLayout");
    }
  }
  return BackendResult<TypeLayout>::success(std::move(result));
}

BackendResult<CallSignature> CallABI::classify(const TargetInfo &target, std::string symbol,
                                               std::vector<ABIValue> parameters,
                                               std::vector<ABIValue> results, bool variadic) {
  if (symbol.empty() || target.pointer_bits == 0) {
    return failureResult<CallSignature>(BackendErrorCode::InvalidABI,
                                        "call ABI requires a symbol and target");
  }
  const bool aarch64 = target.triple.find("aarch64") == 0;
  const std::uint32_t parameter_registers = aarch64 ? 8U : 6U;
  const std::uint32_t result_registers = 2U;
  CallSignature signature;
  signature.symbol = std::move(symbol);
  signature.parameters = std::move(parameters);
  signature.results = std::move(results);
  signature.variadic = variadic;
  signature.uses_sret =
      signature.results.size() > result_registers ||
      std::any_of(signature.results.begin(), signature.results.end(), [](const ABIValue &value) {
        return value.value_class == ABIValueClass::Aggregate && value.size > 16;
      });
  std::uint32_t next_register = signature.uses_sret ? 1U : 0U;
  std::uint64_t stack_offset = 0;
  for (const ABIValue &value : signature.parameters) {
    if (value.size == 0 || value.alignment == 0) {
      return failureResult<CallSignature>(BackendErrorCode::InvalidABI,
                                          "call ABI value has invalid size/alignment");
    }
    const bool indirect = value.value_class == ABIValueClass::Aggregate && value.size > 16;
    if (indirect && next_register < parameter_registers) {
      signature.parameter_locations.push_back(
          {ABILocationKind::Indirect, next_register++, 0, target.pointer_bits / 8U});
    } else if (!indirect && next_register < parameter_registers) {
      signature.parameter_locations.push_back(
          {ABILocationKind::Register, next_register++, 0, value.size});
    } else {
      stack_offset = alignTo(stack_offset, std::max<std::uint32_t>(8U, value.alignment));
      signature.parameter_locations.push_back(
          {indirect ? ABILocationKind::Indirect : ABILocationKind::Stack, 0, stack_offset,
           indirect ? target.pointer_bits / 8U : value.size});
      stack_offset += alignTo(indirect ? target.pointer_bits / 8U : value.size, 8);
    }
  }
  if (signature.uses_sret) {
    for (const ABIValue &value : signature.results) {
      signature.result_locations.push_back({ABILocationKind::Indirect, 0, 0, value.size});
    }
  } else {
    for (std::size_t index = 0; index < signature.results.size(); ++index) {
      signature.result_locations.push_back({ABILocationKind::Register,
                                            static_cast<std::uint32_t>(index), 0,
                                            signature.results[index].size});
    }
  }
  signature.stack_bytes = alignTo(stack_offset, std::max(16U, target.stack_alignment));
  return BackendResult<CallSignature>::success(std::move(signature));
}

const RuntimeDeclaration &RuntimeRegistry::declaration(mir::core::RuntimeOp operation) {
  static const std::vector<RuntimeDeclaration> registry = declarations();
  return registry[static_cast<std::size_t>(operation)];
}

std::vector<RuntimeDeclaration> RuntimeRegistry::declarations() {
  std::vector<RuntimeDeclaration> result;
  result.reserve(static_cast<std::size_t>(mir::core::RuntimeOp::MapMakeManagedHint) + 1U);
  for (std::uint32_t ordinal = 0;
       ordinal <= static_cast<std::uint32_t>(mir::core::RuntimeOp::MapMakeManagedHint); ++ordinal) {
    const auto operation = static_cast<mir::core::RuntimeOp>(ordinal);
    const mir::core::EffectSet effects = mir::core::requiredEffects(operation);
    const bool provider_v1 = operation == mir::core::RuntimeOp::MapMake ||
                             operation == mir::core::RuntimeOp::MapDelete ||
                             operation == mir::core::RuntimeOp::MapClear ||
                             operation == mir::core::RuntimeOp::SliceClear ||
                             operation == mir::core::RuntimeOp::SliceCopy ||
                             operation == mir::core::RuntimeOp::ChannelMake ||
                             operation == mir::core::RuntimeOp::ChannelLength ||
                             operation == mir::core::RuntimeOp::ChannelCapacity ||
                             operation == mir::core::RuntimeOp::ChannelSend ||
                             operation == mir::core::RuntimeOp::ChannelReceive ||
                             operation == mir::core::RuntimeOp::ChannelClose ||
                             operation == mir::core::RuntimeOp::ChannelSelect;
    const std::uint32_t provider_version =
        operation == mir::core::RuntimeOp::MapMakeManagedHint ? 3U
            : operation == mir::core::RuntimeOp::MapLength ||
                  operation == mir::core::RuntimeOp::MapRangeNext ||
                operation == mir::core::RuntimeOp::ChannelMakeManaged ||
                operation == mir::core::RuntimeOp::MapMakeManaged
            ? 2U
        : provider_v1 ? 1U
                      : 0U;
    result.push_back(
        RuntimeDeclaration{operation, provider_version, runtimeSymbol(operation), 1, true, effects,
                           effects.contains(mir::core::Effect::MayPanic) ? RuntimeUnwind::StatusEdge
                                                                         : RuntimeUnwind::NoUnwind,
                           effects.contains(mir::core::Effect::MaySafepoint) ||
                               effects.contains(mir::core::Effect::MayBlock) ||
                               effects.contains(mir::core::Effect::Synchronize),
                           statusReturning(operation, effects)});
  }
  return result;
}

class ProductionArtifact::Impl final {
public:
  Impl(BackendOptions artifact_options, TargetInfo artifact_target,
       std::unique_ptr<llvm::TargetMachine> artifact_machine)
      : options(std::move(artifact_options)), target_info(std::move(artifact_target)),
        machine(std::move(artifact_machine)),
        module(std::make_unique<llvm::Module>("lions", context)) {}

  BackendOptions options;
  TargetInfo target_info;
  std::unique_ptr<llvm::TargetMachine> machine;
  llvm::LLVMContext context;
  std::unique_ptr<llvm::Module> module;
  CallSignature signature;
  LoweringAudit lowering_audit;
  std::uint64_t semantic_hash = 0;
  std::optional<SemanticStackMapArtifact> gc_metadata;
  bool optimized = false;
};

namespace {

BackendStatus installDescriptorSectionV1(ProductionArtifact::Impl &artifact) {
  if (artifact.options.descriptor_bundle_v1.empty()) {
    return artifact.options.descriptor_fingerprint_v1.empty()
               ? BackendStatus::success(std::monostate{})
               : failure(BackendErrorCode::InvalidABI,
                         "descriptor fingerprint is present without descriptor bytes");
  }
  const bool valid_fingerprint =
      artifact.options.descriptor_fingerprint_v1.size() == 64U &&
      std::all_of(artifact.options.descriptor_fingerprint_v1.begin(),
                  artifact.options.descriptor_fingerprint_v1.end(), [](unsigned char byte) {
                    return std::isdigit(byte) != 0 || (byte >= 'a' && byte <= 'f');
                  });
  if (!valid_fingerprint || artifact.options.descriptor_bundle_v1.size() > 64U * 1024U * 1024U ||
      artifact.module->getNamedGlobal("lions.descriptor.bundle.v1") != nullptr) {
    return failure(BackendErrorCode::InvalidABI,
                   "descriptor bundle/fingerprint cannot form one production object section");
  }
  llvm::Constant *data =
      llvm::ConstantDataArray::get(artifact.context, artifact.options.descriptor_bundle_v1);
  auto *section = new llvm::GlobalVariable(*artifact.module, data->getType(), true,
                                           llvm::GlobalValue::PrivateLinkage, data,
                                           "lions.descriptor.bundle.v1");
  section->setSection(".lions.desc.v1");
  section->setAlignment(llvm::Align(8));
  llvm::appendToCompilerUsed(*artifact.module, {section});
  return BackendStatus::success(std::monostate{});
}

BackendStatus installSemanticStackMapSection(ProductionArtifact::Impl &artifact,
                                             const SemanticStackMapArtifact *metadata) {
  if (metadata == nullptr) {
    return BackendStatus::success(std::monostate{});
  }
  if (metadata->bytes.empty() || artifact.module->getNamedGlobal("lions.stackmaps.v0") != nullptr) {
    return failure(BackendErrorCode::InvalidGCMetadata,
                   "semantic stack-map bytes cannot form one production object section");
  }
  std::vector<std::uint8_t> bytes;
  bytes.reserve(metadata->bytes.size());
  for (std::byte byte : metadata->bytes) {
    bytes.push_back(std::to_integer<std::uint8_t>(byte));
  }
  llvm::Constant *data = llvm::ConstantDataArray::get(artifact.context, bytes);
  auto *section =
      new llvm::GlobalVariable(*artifact.module, data->getType(), true,
                               llvm::GlobalValue::PrivateLinkage, data, "lions.stackmaps.v0");
  section->setSection(".lions.stackmaps");
  section->setAlignment(llvm::Align(8));
  llvm::appendToCompilerUsed(*artifact.module, {section});
  return BackendStatus::success(std::monostate{});
}

llvm::Type *llvmType(llvm::LLVMContext &context, mir::core::TypeRef type);

bool containsPublishedGlobalRoot(const mir::core::TypeRef &type, std::size_t depth = 0U) {
  if (depth > 64U)
    return true;
  if (type.managed_reference || type.shape == mir::core::TypeShape::Interface)
    return true;
  if (type.shape == mir::core::TypeShape::Array && !type.element_types.empty())
    return containsPublishedGlobalRoot(type.element_types.front(), depth + 1U);
  if (type.shape == mir::core::TypeShape::Aggregate && !type.field_types.empty()) {
    return std::any_of(type.field_types.begin(), type.field_types.end(),
                       [&](const mir::core::TypeRef &field) {
                         return containsPublishedGlobalRoot(field, depth + 1U);
                       });
  }
  return false;
}

BackendStatus installGlobalRootSection(ProductionArtifact::Impl &artifact,
                                       ArrayRef<mir::core::Body> bodies) {
  llvm::Type *pointer = llvm::PointerType::get(artifact.context, 0);
  llvm::Type *i64 = llvm::Type::getInt64Ty(artifact.context);
  llvm::StructType *range_type =
      llvm::StructType::get(artifact.context, {pointer, i64, pointer, i64});
  const llvm::DataLayout &layout = artifact.module->getDataLayout();
  const std::uint64_t pointer_size = layout.getPointerSize();
  if (pointer_size != sizeof(void *) || layout.getTypeAllocSize(range_type).getFixedValue() != 32U)
    return failure(BackendErrorCode::InvalidABI,
                   "global-root publication requires the frozen 64-bit RootRange layout");

  std::set<std::string, std::less<>> emitted;
  std::vector<llvm::Constant *> ranges;
  for (const mir::core::Body &body : bodies) {
    for (const mir::core::GlobalDecl &global : body.globals) {
      if (global.imported || !containsPublishedGlobalRoot(global.type))
        continue;
      const std::string symbol = mangleBody(global.name);
      if (!emitted.insert(symbol).second)
        continue;
      llvm::GlobalVariable *storage = artifact.module->getNamedGlobal(symbol);
      llvm::Type *value_type = llvmType(artifact.context, global.type);
      if (storage == nullptr || value_type == nullptr || !value_type->isSized())
        return failure(BackendErrorCode::InvalidABI,
                       "managed package global has no concrete root storage");
      const std::uint64_t bytes = layout.getTypeAllocSize(value_type).getFixedValue();
      const std::size_t words =
          static_cast<std::size_t>((bytes + pointer_size - 1U) / pointer_size);
      std::vector<std::uint8_t> bitmap(words, 0U);
      std::function<void(llvm::Type *, std::uint64_t)> mark = [&](llvm::Type *current,
                                                                  std::uint64_t offset) {
        if (current->isPointerTy()) {
          bitmap[static_cast<std::size_t>(offset / pointer_size)] = 1U;
          return;
        }
        if (auto *structure = llvm::dyn_cast<llvm::StructType>(current)) {
          const llvm::StructLayout *structure_layout = layout.getStructLayout(structure);
          for (std::size_t index = 0; index < structure->getNumElements(); ++index)
            mark(structure->getElementType(index),
                 offset + structure_layout->getElementOffset(index));
          return;
        }
        if (auto *array = llvm::dyn_cast<llvm::ArrayType>(current)) {
          const std::uint64_t stride =
              layout.getTypeAllocSize(array->getElementType()).getFixedValue();
          for (std::uint64_t index = 0; index < array->getNumElements(); ++index)
            mark(array->getElementType(), offset + index * stride);
        }
      };
      mark(value_type, 0U);
      if (std::none_of(bitmap.begin(), bitmap.end(), [](std::uint8_t value) { return value != 0; }))
        return failure(BackendErrorCode::InvalidABI,
                       "managed package global produced an empty root bitmap");
      llvm::Constant *bitmap_data = llvm::ConstantDataArray::get(artifact.context, bitmap);
      auto *bitmap_global = new llvm::GlobalVariable(
          *artifact.module, bitmap_data->getType(), true, llvm::GlobalValue::PrivateLinkage,
          bitmap_data, "lions.global.root.bitmap." + std::to_string(ranges.size()));
      bitmap_global->setAlignment(llvm::Align(1));
      ranges.push_back(llvm::ConstantStruct::get(
          range_type, {storage, llvm::ConstantInt::get(i64, bytes), bitmap_global,
                       llvm::ConstantInt::get(i64, bitmap.size())}));
    }
  }
  if (ranges.empty())
    return BackendStatus::success(std::monostate{});
  llvm::ArrayType *table_type = llvm::ArrayType::get(range_type, ranges.size());
  auto *table = new llvm::GlobalVariable(
      *artifact.module, table_type, true, llvm::GlobalValue::PrivateLinkage,
      llvm::ConstantArray::get(table_type, ranges), "lions.global.roots.v1");
  table->setSection("lions_gcroots_v1");
  table->setAlignment(llvm::Align(8));
  llvm::appendToCompilerUsed(*artifact.module, {table});

  // Publish one complete Object ABI v0 ModuleDescriptor next to the root
  // table.  Language startup can now discover every package descriptor via
  // __start/__stop_lions_modules_v0 and hand the range to Runtime without
  // reconstructing RootRange records in a harness.  The image owns every
  // referenced constant for the lifetime required by Runtime::registerModule.
  llvm::Type *i32 = llvm::Type::getInt32Ty(artifact.context);
  llvm::StructType *closure_type = llvm::StructType::get(artifact.context, {pointer, pointer});
  llvm::StructType *module_type =
      llvm::StructType::get(artifact.context, {i64, i32, i32, pointer, pointer, i64, pointer, i64,
                                               pointer, i64, closure_type});
  if (layout.getTypeAllocSize(module_type).getFixedValue() !=
      sizeof(runtime::abi::ModuleDescriptor))
    return failure(BackendErrorCode::InvalidABI,
                   "module publication requires the frozen Object ABI v0 layout");
  const std::string module_name = bodies.empty() ? "lions.empty" : bodies.front().stable_name;
  llvm::Constant *name_data =
      llvm::ConstantDataArray::getString(artifact.context, module_name, true);
  auto *name = new llvm::GlobalVariable(*artifact.module, name_data->getType(), true,
                                        llvm::GlobalValue::PrivateLinkage, name_data,
                                        "lions.module.name.v0");
  name->setAlignment(llvm::Align(1));
  llvm::Constant *null_pointer =
      llvm::ConstantPointerNull::get(llvm::PointerType::get(artifact.context, 0));
  llvm::Constant *descriptor = llvm::ConstantStruct::get(
      module_type,
      {llvm::ConstantInt::get(i64, runtime::abi::module_magic),
       llvm::ConstantInt::get(i32, runtime::abi::object_abi_version),
       llvm::ConstantInt::get(i32, runtime::abi::helper_abi_version), name, null_pointer,
       llvm::ConstantInt::get(i64, 0), table, llvm::ConstantInt::get(i64, ranges.size()),
       null_pointer, llvm::ConstantInt::get(i64, 0),
       llvm::ConstantStruct::get(closure_type, {null_pointer, null_pointer})});
  llvm::ArrayType *descriptor_table_type = llvm::ArrayType::get(module_type, 1);
  auto *descriptor_table = new llvm::GlobalVariable(
      *artifact.module, descriptor_table_type, true, llvm::GlobalValue::PrivateLinkage,
      llvm::ConstantArray::get(descriptor_table_type, {descriptor}), "lions.module.descriptor.v0");
  descriptor_table->setSection("lions_modules_v0");
  descriptor_table->setAlignment(llvm::Align(8));
  llvm::appendToCompilerUsed(*artifact.module, {descriptor_table});
  return BackendStatus::success(std::monostate{});
}

llvm::Type *llvmType(llvm::LLVMContext &context, mir::core::TypeRef type) {
  switch (type.shape) {
  case mir::core::TypeShape::Void:
    return llvm::Type::getVoidTy(context);
  case mir::core::TypeShape::Bool:
    return llvm::Type::getInt1Ty(context);
  case mir::core::TypeShape::Int:
    return type.integer_bits == 0U ? nullptr : llvm::IntegerType::get(context, type.integer_bits);
  case mir::core::TypeShape::String:
    return llvm::StructType::get(
        context, {llvm::PointerType::get(context, 0), llvm::Type::getInt64Ty(context)});
  case mir::core::TypeShape::Slice:
    if (type.element_shape != mir::core::TypeShape::Bool &&
        type.element_shape != mir::core::TypeShape::String &&
        type.element_shape != mir::core::TypeShape::Int &&
        type.element_shape != mir::core::TypeShape::Pointer &&
        type.element_shape != mir::core::TypeShape::UnsafePointer &&
        type.element_shape != mir::core::TypeShape::Aggregate &&
        type.element_shape != mir::core::TypeShape::Interface &&
        type.element_shape != mir::core::TypeShape::Slice &&
        type.element_shape != mir::core::TypeShape::Map)
      return nullptr;
    return llvm::StructType::get(context, {llvm::PointerType::get(context, 0),
                                           llvm::Type::getInt64Ty(context),
                                           llvm::Type::getInt64Ty(context)});
  case mir::core::TypeShape::Array: {
    llvm::Type *element = nullptr;
    if (!type.element_types.empty())
      element = llvmType(context, type.element_types.front());
    else if (type.element_shape == mir::core::TypeShape::String)
      element =
          llvmType(context, mir::core::TypeRef{type.element_id, mir::core::TypeShape::String});
    else if (type.element_shape == mir::core::TypeShape::Int && type.element_integer_bits != 0U)
      element = llvm::IntegerType::get(context, type.element_integer_bits);
    else if (type.element_shape == mir::core::TypeShape::Pointer ||
             type.element_shape == mir::core::TypeShape::UnsafePointer)
      element = llvm::PointerType::get(context, 0);
    if (element == nullptr || element->isVoidTy() || type.array_length == 0U)
      return nullptr;
    return llvm::ArrayType::get(element, type.array_length);
  }
  case mir::core::TypeShape::Map:
  case mir::core::TypeShape::Pointer:
  case mir::core::TypeShape::UnsafePointer:
    return llvm::PointerType::get(context, 0);
  case mir::core::TypeShape::Interface:
    return llvm::StructType::get(
        context, {llvm::PointerType::get(context, 0), llvm::PointerType::get(context, 0)});
  case mir::core::TypeShape::Aggregate: {
    if (type.field_shapes.empty() || type.field_shapes.size() != type.field_ids.size())
      return nullptr;
    std::vector<llvm::Type *> fields;
    fields.reserve(type.field_shapes.size());
    for (std::size_t index = 0; index < type.field_shapes.size(); ++index) {
      llvm::Type *lowered = type.field_types.empty() ? layoutType(context, type.field_shapes[index])
                                                     : llvmType(context, type.field_types[index]);
      if (lowered == nullptr || lowered->isVoidTy())
        return nullptr;
      fields.push_back(lowered);
    }
    return llvm::StructType::get(context, fields);
  }
  case mir::core::TypeShape::Tuple:
  case mir::core::TypeShape::Invalid:
    return nullptr;
  }
  return nullptr;
}

bool staticallyRegularMapType(const mir::core::TypeRef &type, std::size_t depth = 0U) {
  if (depth > 64U)
    return false;
  if (type.shape == mir::core::TypeShape::Bool || type.shape == mir::core::TypeShape::Int)
    return true;
  if (type.shape != mir::core::TypeShape::Aggregate || type.field_types.empty())
    return false;
  return std::all_of(type.field_types.begin(), type.field_types.end(),
                     [depth](const mir::core::TypeRef &field) {
                       return staticallyRegularMapType(field, depth + 1U);
                     });
}

class BodyLowering final {
public:
  BodyLowering(const mir::core::Body &source, ProductionArtifact::Impl &artifact,
               const SemanticStackMapArtifact *gc_metadata)
      : source_(source), artifact_(artifact), gc_metadata_(gc_metadata), builder_(artifact.context),
        lazy_channel_language_frame_(canDelayChannelLanguageFrame()) {}

  BackendStatus run() {
    artifact_.module->setModuleIdentifier(mangleBody(source_.stable_name));
    artifact_.module->setSourceFileName(source_.package_body ? source_.source_name : "book05.go");
    artifact_.module->setTargetTriple(llvm::Triple(artifact_.target_info.triple));
    artifact_.module->setDataLayout(artifact_.machine->createDataLayout());
    if (auto status = declareGlobals(); !status) {
      return status;
    }
    if (auto status = declareFunction(); !status) {
      return status;
    }
    createModuleRegistration();
    createBlocks();
    if (auto status = allocateLocals(); !status) {
      return status;
    }
    if (source_.language_frame_managed) {
      auto status =
          lazy_channel_language_frame_ ? emitLanguageFrameStorageOnly() : emitLanguageFrameEnter();
      if (!status)
        return status;
    }
    attachDebugInfo();
    for (const mir::core::BasicBlock &block : source_.blocks) {
      if (auto status = lowerBlock(block); !status) {
        return status;
      }
    }
    createEntryWrapper();
    if (debug_builder_) {
      debug_builder_->finalize();
    }
    return BackendStatus::success(std::monostate{});
  }

private:
  const mir::core::Body &source_;
  ProductionArtifact::Impl &artifact_;
  const SemanticStackMapArtifact *gc_metadata_ = nullptr;
  llvm::IRBuilder<> builder_;
  llvm::Function *function_ = nullptr;
  llvm::Type *result_type_ = nullptr;
  std::vector<mir::core::LocalID> return_locals_;
  std::vector<mir::core::LocalID> parameter_locals_;
  std::vector<llvm::AllocaInst *> locals_;
  std::vector<llvm::Value *> relocated_locals_;
  std::vector<llvm::BasicBlock *> blocks_;
  std::unique_ptr<llvm::DIBuilder> debug_builder_;
  llvm::DIFile *debug_file_ = nullptr;
  llvm::DISubprogram *debug_subprogram_ = nullptr;
  std::uint32_t defer_index_ = 0;
  llvm::AllocaInst *language_frame_context_ = nullptr;
  std::uint64_t reserved_slice_stack_bytes_ = 0;
  llvm::AllocaInst *language_frame_token_ = nullptr;
  bool lazy_channel_language_frame_ = false;
  mir::core::BasicBlockID current_block_;

  struct StackMapPlacement final {
    const mir::core::Terminator *allocation = nullptr;
    llvm::AllocaInst *storage = nullptr;
    llvm::AllocaInst *active = nullptr;
    std::uint64_t storage_bytes = 0;
  };
  std::vector<StackMapPlacement> stack_map_placements_;

  [[nodiscard]] bool canDelayChannelLanguageFrame() const {
    if (!source_.language_frame_managed || !source_.recovery_result_locals.empty())
      return false;
    std::vector<mir::core::BasicBlockID> channel_panic_blocks;
    bool has_channel_operation = false;
    for (const mir::core::BasicBlock &block : source_.blocks) {
      const mir::core::Terminator &terminator = block.terminator;
      if (terminator.kind == mir::core::TerminatorKind::Call)
        return false;
      if (terminator.kind == mir::core::TerminatorKind::Runtime) {
        const bool send = terminator.runtime_op == mir::core::RuntimeOp::ChannelSend;
        const bool select = terminator.runtime_op == mir::core::RuntimeOp::ChannelSelect &&
                            !terminator.select_has_default;
        if (!send && !select)
          return false;
        has_channel_operation = true;
        for (const mir::core::Edge &edge : terminator.edges) {
          if (edge.kind == mir::core::EdgeKind::Panic)
            channel_panic_blocks.push_back(edge.target);
        }
      }
    }
    if (!has_channel_operation)
      return false;
    for (const mir::core::BasicBlock &block : source_.blocks) {
      if (block.terminator.kind != mir::core::TerminatorKind::Panic)
        continue;
      if (std::find(channel_panic_blocks.begin(), channel_panic_blocks.end(), block.id) ==
          channel_panic_blocks.end())
        return false;
    }
    return true;
  }

  llvm::GlobalVariable *privateConstant(std::string name, llvm::Constant *initializer,
                                        llvm::Align alignment) {
    llvm::GlobalVariable *existing = artifact_.module->getNamedGlobal(name);
    if (existing != nullptr) {
      return existing->isConstant() && existing->hasInitializer() &&
                     existing->getInitializer() == initializer
                 ? existing
                 : nullptr;
    }
    auto *created =
        new llvm::GlobalVariable(*artifact_.module, initializer->getType(), true,
                                 llvm::GlobalValue::PrivateLinkage, initializer, std::move(name));
    created->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
    created->setAlignment(alignment);
    return created;
  }

  llvm::GlobalVariable *deferInvocationSlot() {
    constexpr std::string_view symbol = "lions.compiler.v1.defer_invocation";
    if (llvm::GlobalVariable *existing = artifact_.module->getNamedGlobal(symbol))
      return existing;
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    auto *slot = new llvm::GlobalVariable(
        *artifact_.module, pointer, false, llvm::GlobalValue::LinkOnceODRLinkage,
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)), symbol);
    slot->setThreadLocal(true);
    slot->setThreadLocalMode(llvm::GlobalVariable::GeneralDynamicTLSModel);
    slot->setAlignment(llvm::Align(artifact_.module->getDataLayout().getPointerABIAlignment(0)));
    llvm::Comdat *comdat = artifact_.module->getOrInsertComdat(std::string(symbol));
    comdat->setSelectionKind(llvm::Comdat::Any);
    slot->setComdat(comdat);
    return slot;
  }

  llvm::Constant *aggregateElementConstant(const mir::core::Constant &value,
                                           std::string_view symbol) {
    if (value.kind == mir::core::ConstantKind::String) {
      auto *string_type =
          llvm::dyn_cast_or_null<llvm::StructType>(llvmType(artifact_.context, value.type));
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      if (string_type == nullptr || string_type->getNumElements() != 2U)
        return nullptr;
      llvm::Constant *data =
          llvm::ConstantPointerNull::get(llvm::PointerType::get(artifact_.context, 0));
      if (!value.string.empty()) {
        llvm::Constant *bytes = llvm::ConstantDataArray::getString(
            artifact_.context, llvm::StringRef(value.string.data(), value.string.size()), false);
        llvm::GlobalVariable *storage =
            privateConstant(std::string(symbol) + ".bytes", bytes, llvm::Align(1));
        if (storage == nullptr)
          return nullptr;
        data = storage;
      }
      return llvm::ConstantStruct::get(string_type,
                                       {data, llvm::ConstantInt::get(i64, value.string.size())});
    }
    if (value.kind == mir::core::ConstantKind::Aggregate &&
        value.type.shape == mir::core::TypeShape::Aggregate) {
      auto *structure =
          llvm::dyn_cast_or_null<llvm::StructType>(llvmType(artifact_.context, value.type));
      if (structure == nullptr || structure->getNumElements() != value.elements.size())
        return nullptr;
      std::vector<llvm::Constant *> fields;
      fields.reserve(value.elements.size());
      for (std::size_t index = 0; index < value.elements.size(); ++index) {
        llvm::Constant *field = aggregateElementConstant(
            value.elements[index], std::string(symbol) + ".field." + std::to_string(index));
        if (field == nullptr || field->getType() != structure->getElementType(index))
          return nullptr;
        fields.push_back(field);
      }
      return llvm::ConstantStruct::get(structure, fields);
    }
    return llvm::dyn_cast_or_null<llvm::Constant>(constant(value));
  }

  llvm::Constant *globalInitializer(const mir::core::GlobalDecl &global, std::string_view symbol) {
    if (global.initializer.kind == mir::core::ConstantKind::Nil &&
        global.type.shape == mir::core::TypeShape::Slice) {
      return llvm::ConstantAggregateZero::get(llvmType(artifact_.context, global.type));
    }
    if (global.initializer.kind == mir::core::ConstantKind::Aggregate &&
        global.type.shape == mir::core::TypeShape::Array) {
      auto *array_type =
          llvm::dyn_cast_or_null<llvm::ArrayType>(llvmType(artifact_.context, global.type));
      if (array_type == nullptr ||
          array_type->getNumElements() != global.initializer.elements.size())
        return nullptr;
      std::vector<llvm::Constant *> elements;
      elements.reserve(global.initializer.elements.size());
      for (std::size_t index = 0; index < global.initializer.elements.size(); ++index) {
        llvm::Constant *element =
            aggregateElementConstant(global.initializer.elements[index],
                                     std::string(symbol) + ".element." + std::to_string(index));
        if (element == nullptr || element->getType() != array_type->getElementType())
          return nullptr;
        elements.push_back(element);
      }
      return llvm::ConstantArray::get(array_type, elements);
    }
    if (global.initializer.kind != mir::core::ConstantKind::Aggregate ||
        global.type.shape != mir::core::TypeShape::Slice || global.initializer.elements.empty()) {
      return llvm::dyn_cast_or_null<llvm::Constant>(constant(global.initializer));
    }
    if (global.type.element_shape == mir::core::TypeShape::Aggregate) {
      std::vector<llvm::Constant *> elements;
      elements.reserve(global.initializer.elements.size());
      llvm::Type *element_type =
          llvmType(artifact_.context, global.initializer.elements.front().type);
      if (element_type == nullptr)
        return nullptr;
      for (std::size_t index = 0; index < global.initializer.elements.size(); ++index) {
        llvm::Constant *element =
            aggregateElementConstant(global.initializer.elements[index],
                                     std::string(symbol) + ".element." + std::to_string(index));
        if (element == nullptr || element->getType() != element_type)
          return nullptr;
        elements.push_back(element);
      }
      llvm::ArrayType *array_type = llvm::ArrayType::get(element_type, elements.size());
      llvm::GlobalVariable *backing =
          privateConstant(std::string(symbol) + ".backing",
                          llvm::ConstantArray::get(array_type, elements), llvm::Align(8));
      auto *slice_type =
          llvm::dyn_cast_or_null<llvm::StructType>(llvmType(artifact_.context, global.type));
      if (backing == nullptr || slice_type == nullptr || slice_type->getNumElements() != 3U)
        return nullptr;
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      const std::uint64_t length = elements.size();
      return llvm::ConstantStruct::get(slice_type, {backing, llvm::ConstantInt::get(i64, length),
                                                    llvm::ConstantInt::get(i64, length)});
    }
    if (global.type.element_shape != mir::core::TypeShape::String)
      return nullptr;
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *string_type = llvm::StructType::get(
        artifact_.context, {llvm::PointerType::get(artifact_.context, 0), i64});
    std::vector<llvm::Constant *> strings;
    strings.reserve(global.initializer.elements.size());
    for (std::size_t index = 0; index < global.initializer.elements.size(); ++index) {
      const mir::core::Constant &element = global.initializer.elements[index];
      if (element.kind != mir::core::ConstantKind::String ||
          element.type.shape != mir::core::TypeShape::String) {
        return nullptr;
      }
      llvm::Constant *bytes = llvm::ConstantDataArray::getString(
          artifact_.context, llvm::StringRef(element.string.data(), element.string.size()), false);
      llvm::GlobalVariable *storage = privateConstant(
          std::string(symbol) + ".string." + std::to_string(index), bytes, llvm::Align(1));
      if (storage == nullptr)
        return nullptr;
      strings.push_back(llvm::ConstantStruct::get(
          string_type, {storage, llvm::ConstantInt::get(i64, element.string.size())}));
    }
    llvm::ArrayType *array_type = llvm::ArrayType::get(string_type, strings.size());
    llvm::Constant *array = llvm::ConstantArray::get(array_type, strings);
    llvm::GlobalVariable *backing =
        privateConstant(std::string(symbol) + ".backing", array, llvm::Align(8));
    if (backing == nullptr)
      return nullptr;
    llvm::StructType *slice_type =
        llvm::cast<llvm::StructType>(llvmType(artifact_.context, global.type));
    const std::uint64_t length = strings.size();
    return llvm::ConstantStruct::get(slice_type, {backing, llvm::ConstantInt::get(i64, length),
                                                  llvm::ConstantInt::get(i64, length)});
  }

  BackendStatus declareGlobals() {
    for (const mir::core::GlobalDecl &global : source_.globals) {
      llvm::Type *type = llvmType(artifact_.context, global.type);
      const std::string symbol = mangleBody(global.name);
      llvm::Constant *initializer = global.imported ? nullptr : globalInitializer(global, symbol);
      if (type == nullptr || type->isVoidTy() || (!global.imported && initializer == nullptr)) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "package global has an unsupported type or initializer");
      }
      llvm::GlobalVariable *existing = artifact_.module->getNamedGlobal(symbol);
      if (existing == nullptr) {
        existing =
            new llvm::GlobalVariable(*artifact_.module, type, false,
                                     llvm::GlobalValue::ExternalLinkage, initializer, symbol);
        existing->setAlignment(
            llvm::Align(global.type.shape == mir::core::TypeShape::Bool ? 1 : 8));
      } else if (existing->getValueType() != type ||
                 (!global.imported &&
                  (!existing->hasInitializer() || existing->getInitializer() != initializer))) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "package bodies disagree on a global declaration");
      }
    }
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus declareFunction() {
    std::vector<llvm::Type *> parameters;
    std::vector<ABIValue> abi_parameters;
    std::vector<ABIValue> abi_results;
    for (const mir::core::LocalDecl &local : source_.locals) {
      llvm::Type *type = llvmType(artifact_.context, local.type);
      if (type == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "production backend requires concrete scalar/pointer local types");
      }
      if (type->isVoidTy()) {
        if (local.role == mir::core::LocalRole::Return) {
          continue;
        }
        return failure(BackendErrorCode::UnsupportedMIR,
                       "only a return marker may use the void MIR type");
      }
      const bool pointer = local.type.shape == mir::core::TypeShape::Pointer ||
                           local.type.shape == mir::core::TypeShape::UnsafePointer ||
                           local.type.shape == mir::core::TypeShape::Map;
      const bool aggregate_value = local.type.shape == mir::core::TypeShape::Interface ||
                                   local.type.shape == mir::core::TypeShape::String ||
                                   local.type.shape == mir::core::TypeShape::Slice ||
                                   local.type.shape == mir::core::TypeShape::Array ||
                                   local.type.shape == mir::core::TypeShape::Aggregate;
      const std::uint64_t aggregate_size =
          aggregate_value ? artifact_.module->getDataLayout().getTypeAllocSize(type).getFixedValue()
                          : 0U;
      const std::uint32_t aggregate_alignment =
          aggregate_value ? artifact_.module->getDataLayout().getABITypeAlign(type).value() : 0U;
      ABIValue abi_value{local.type,
                         local.type.shape == mir::core::TypeShape::Slice
                             ? 3U * (artifact_.target_info.pointer_bits / 8U)
                         : aggregate_value ? aggregate_size
                         : pointer         ? artifact_.target_info.pointer_bits / 8U
                         : local.type.shape == mir::core::TypeShape::Bool ? 1U
                         : local.type.shape == mir::core::TypeShape::Int
                             ? std::max<std::uint32_t>(1U, local.type.integer_bits / 8U)
                             : 8U,
                         aggregate_value ? aggregate_alignment
                         : pointer       ? artifact_.target_info.pointer_alignment
                         : local.type.shape == mir::core::TypeShape::Bool ? 1U
                         : local.type.shape == mir::core::TypeShape::Int
                             ? std::max<std::uint32_t>(1U, local.type.integer_bits / 8U)
                             : 8U,
                         aggregate_value ? ABIValueClass::Aggregate
                         : pointer       ? ABIValueClass::Pointer
                                         : ABIValueClass::Integer};
      if (local.role == mir::core::LocalRole::Parameter) {
        parameter_locals_.push_back(local.id);
        parameters.push_back(type);
        abi_parameters.push_back(abi_value);
      } else if (local.role == mir::core::LocalRole::Return) {
        return_locals_.push_back(local.id);
        abi_results.push_back(abi_value);
      }
    }
    if (return_locals_.empty()) {
      result_type_ = llvm::Type::getVoidTy(artifact_.context);
    } else if (return_locals_.size() == 1) {
      result_type_ = llvmType(artifact_.context, source_.local(return_locals_[0])->type);
    } else {
      std::vector<llvm::Type *> results;
      for (mir::core::LocalID local : return_locals_) {
        results.push_back(llvmType(artifact_.context, source_.local(local)->type));
      }
      result_type_ = llvm::StructType::get(artifact_.context, results);
    }
    auto signature = CallABI::classify(artifact_.target_info, mangleBody(source_.stable_name),
                                       std::move(abi_parameters), std::move(abi_results));
    if (!signature) {
      return BackendStatus::failure(signature.error());
    }
    artifact_.signature = std::move(signature).value();
    llvm::FunctionType *function_type = llvm::FunctionType::get(result_type_, parameters, false);
    llvm::FunctionCallee declaration =
        artifact_.module->getOrInsertFunction(artifact_.signature.symbol, function_type);
    function_ = llvm::dyn_cast<llvm::Function>(declaration.getCallee());
    if (function_ == nullptr || function_->getFunctionType() != function_type ||
        !function_->empty()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "package contains a duplicate or ABI-incompatible function symbol");
    }
    function_->setLinkage(source_.linkonce_odr ? llvm::GlobalValue::LinkOnceODRLinkage
                                               : llvm::GlobalValue::ExternalLinkage);
    if (source_.linkonce_odr) {
      llvm::Comdat *comdat = artifact_.module->getOrInsertComdat(artifact_.signature.symbol);
      comdat->setSelectionKind(llvm::Comdat::Any);
      function_->setComdat(comdat);
      llvm::appendToCompilerUsed(*artifact_.module, llvm::ArrayRef<llvm::GlobalValue *>{function_});
    }
    function_->setUWTableKind(llvm::UWTableKind::Default);
    return BackendStatus::success(std::monostate{});
  }

  void createModuleRegistration() {
    auto *bytes = llvm::ConstantDataArray::getString(artifact_.context, source_.stable_name, true);
    auto *registration =
        new llvm::GlobalVariable(*artifact_.module, bytes->getType(), true,
                                 llvm::GlobalValue::PrivateLinkage, bytes, "lions.module.v0");
    registration->setSection(".lions.module");
    registration->setAlignment(llvm::Align(1));
    llvm::appendToCompilerUsed(*artifact_.module, {registration});
  }

  void createBlocks() {
    blocks_.resize(source_.blocks.size(), nullptr);
    for (const mir::core::BasicBlock &block : source_.blocks) {
      blocks_[block.id.value() - 1U] = llvm::BasicBlock::Create(
          artifact_.context, "bb" + std::to_string(block.id.value()), function_);
    }
  }

  BackendStatus allocateLocals() {
    llvm::BasicBlock *entry = blocks_[source_.entry.value() - 1U];
    builder_.SetInsertPoint(entry);
    locals_.resize(source_.locals.size(), nullptr);
    relocated_locals_.resize(source_.locals.size(), nullptr);
    for (const mir::core::LocalDecl &local : source_.locals) {
      llvm::Type *type = llvmType(artifact_.context, local.type);
      if (type != nullptr && type->isVoidTy() && local.role == mir::core::LocalRole::Return) {
        continue;
      }
      if (type == nullptr || type->isVoidTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "void/aggregate storage local is not supported by Book 5 scalar backend");
      }
      llvm::AllocaInst *storage = builder_.CreateAlloca(type, nullptr, local.name);
      locals_[local.id.value() - 1U] = storage;
    }
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    // Bound all caller-owned map backing in a function. Once the larger
    // hinted reservation is exhausted, retain the small handle and let its
    // provider allocate table storage. Excess handles use managed placement.
    constexpr std::uint64_t maximum_function_map_stack_bytes = 16384U;
    std::uint64_t reserved_map_stack_bytes = 0;
    // Select owners before their contained values so the stack budget cannot
    // leave a stack map referenced by a container with managed lifetime.
    for (auto block_it = source_.blocks.rbegin(); block_it != source_.blocks.rend(); ++block_it) {
      const mir::core::BasicBlock &block = *block_it;
      if (!mapAllocationCanUseStack(block.terminator))
        continue;
      if (reserved_map_stack_bytes >
          maximum_function_map_stack_bytes - runtime::mapabi::stackStorageBytesV1)
        continue;
      const mir::core::LocalID destination = block.terminator.destinations.front().local;
      const mir::core::LocalDecl *local = source_.local(destination);
      const std::uint64_t storage_bytes =
          block.terminator.runtime_op == mir::core::RuntimeOp::MapMakeManagedHint &&
                  reserved_map_stack_bytes <= maximum_function_map_stack_bytes -
                                                  runtime::mapabi::hintedStackStorageBytesV2
              ? runtime::mapabi::hintedStackStorageBytesV2
              : runtime::mapabi::stackStorageBytesV1;
      reserved_map_stack_bytes += storage_bytes;
      llvm::ArrayType *map_handle_type = llvm::ArrayType::get(i8, storage_bytes);
      llvm::AllocaInst *storage =
          builder_.CreateAlloca(map_handle_type, nullptr, local->name + ".stack.handle");
      storage->setAlignment(llvm::Align(runtime::mapabi::stackStorageAlignmentV1));
      llvm::AllocaInst *active =
          builder_.CreateAlloca(pointer, nullptr, local->name + ".stack.active");
      builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                           active);
      stack_map_placements_.push_back(
          StackMapPlacement{&block.terminator, storage, active, storage_bytes});
    }
    std::reverse(stack_map_placements_.begin(), stack_map_placements_.end());
    std::size_t parameter_index = 0;
    for (llvm::Argument &argument : function_->args()) {
      argument.setName(source_.local(parameter_locals_[parameter_index])->name);
      builder_.CreateStore(&argument, localPointer(parameter_locals_[parameter_index]));
      ++parameter_index;
    }
    return BackendStatus::success(std::monostate{});
  }

  void attachDebugInfo() {
    if (!artifact_.options.emit_debug_info) {
      return;
    }
    debug_builder_ = std::make_unique<llvm::DIBuilder>(*artifact_.module);
    debug_file_ =
        debug_builder_->createFile(source_.package_body ? source_.source_name : "book05.go", ".");
    static_cast<void>(debug_builder_->createCompileUnit(
        llvm::dwarf::DW_LANG_C, debug_file_, "Lions book-05",
        artifact_.options.optimization != BackendOptimization::O0, "", 0));
    auto *subroutine = debug_builder_->createSubroutineType(
        debug_builder_->getOrCreateTypeArray(llvm::ArrayRef<llvm::Metadata *>{}));
    llvm::DISubprogram::DISPFlags subprogram_flags = llvm::DISubprogram::SPFlagDefinition;
    if (artifact_.options.optimization != BackendOptimization::O0) {
      subprogram_flags |= llvm::DISubprogram::SPFlagOptimized;
    }
    debug_subprogram_ = debug_builder_->createFunction(
        debug_file_, source_.stable_name, artifact_.signature.symbol, debug_file_, 1, subroutine, 1,
        llvm::DINode::FlagPrototyped, subprogram_flags);
    function_->setSubprogram(debug_subprogram_);
    // Module flags describe the package object, not an individual function.
    // Package lowering reuses one LLVM module for every MIR body, so only the
    // first body may install them.
    if (artifact_.module->getModuleFlag("Debug Info Version") == nullptr) {
      artifact_.module->addModuleFlag(llvm::Module::Warning, "Debug Info Version",
                                      llvm::DEBUG_METADATA_VERSION);
    }
    if (artifact_.module->getModuleFlag("Dwarf Version") == nullptr) {
      artifact_.module->addModuleFlag(llvm::Module::Warning, "Dwarf Version", 5);
    }
    unsigned parameter_number = 1;
    const llvm::DILocation *location =
        llvm::DILocation::get(artifact_.context, 1, 1, debug_subprogram_);
    for (const mir::core::LocalDecl &local : source_.locals) {
      llvm::AllocaInst *storage = localPointer(local.id);
      if (storage == nullptr) {
        continue;
      }
      llvm::DIType *debug_type = nullptr;
      switch (local.type.shape) {
      case mir::core::TypeShape::Bool:
        debug_type = debug_builder_->createBasicType("bool", 8, llvm::dwarf::DW_ATE_boolean);
        break;
      case mir::core::TypeShape::Int:
        debug_type = debug_builder_->createBasicType(
            local.type.integer_signed ? "int" : "uint", local.type.integer_bits,
            local.type.integer_signed ? llvm::dwarf::DW_ATE_signed : llvm::dwarf::DW_ATE_unsigned);
        break;
      case mir::core::TypeShape::String:
      case mir::core::TypeShape::Slice:
      case mir::core::TypeShape::Array:
        break;
      case mir::core::TypeShape::Map:
      case mir::core::TypeShape::Pointer:
      case mir::core::TypeShape::UnsafePointer:
        debug_type = debug_builder_->createBasicType("uintptr", artifact_.target_info.pointer_bits,
                                                     llvm::dwarf::DW_ATE_unsigned);
        break;
      case mir::core::TypeShape::Interface:
        break;
      case mir::core::TypeShape::Void:
      case mir::core::TypeShape::Tuple:
      case mir::core::TypeShape::Aggregate:
      case mir::core::TypeShape::Invalid:
        break;
      }
      if (debug_type == nullptr) {
        continue;
      }
      llvm::DILocalVariable *variable = nullptr;
      if (local.role == mir::core::LocalRole::Parameter) {
        variable = debug_builder_->createParameterVariable(
            debug_subprogram_, local.name, parameter_number++, debug_file_, 1, debug_type, true);
      } else {
        variable = debug_builder_->createAutoVariable(debug_subprogram_, local.name, debug_file_, 1,
                                                      debug_type, true);
      }
      static_cast<void>(debug_builder_->insertDeclare(storage, variable,
                                                      debug_builder_->createExpression(), location,
                                                      blocks_[source_.entry.value() - 1U]));
    }
  }

  llvm::AllocaInst *localPointer(mir::core::LocalID local) const {
    return local.isValid() && local.value() <= locals_.size() ? locals_[local.value() - 1U]
                                                              : nullptr;
  }

  llvm::Value *gcRootStorage(const StackMapSitePlan &site, std::size_t index,
                             llvm::Type *&value_type) {
    value_type = nullptr;
    if (index >= site.location_locals.size() ||
        site.location_paths.size() != site.location_locals.size() ||
        site.location_dynamic.size() != site.location_locals.size())
      return nullptr;
    llvm::Value *storage = localPointer(site.location_locals[index]);
    if (storage == nullptr)
      return nullptr;
    llvm::Type *current = llvm::cast<llvm::AllocaInst>(storage)->getAllocatedType();
    for (std::uint32_t component : site.location_paths[index]) {
      if (auto *structure = llvm::dyn_cast<llvm::StructType>(current)) {
        if (component >= structure->getNumElements())
          return nullptr;
        storage = builder_.CreateStructGEP(structure, storage, component, "gc.root.field");
        current = structure->getElementType(component);
        continue;
      }
      if (auto *array = llvm::dyn_cast<llvm::ArrayType>(current)) {
        if (component >= array->getNumElements())
          return nullptr;
        llvm::Value *indices[] = {
            llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
            llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), component),
        };
        storage = builder_.CreateInBoundsGEP(array, storage, indices, "gc.root.element");
        current = array->getElementType();
        continue;
      }
      return nullptr;
    }
    if (!current->isPointerTy())
      return nullptr;
    value_type = current;
    return storage;
  }

  llvm::GlobalVariable *globalPointer(mir::core::GlobalID global) const {
    const mir::core::GlobalDecl *declaration = source_.global(global);
    return declaration == nullptr ? nullptr
                                  : artifact_.module->getNamedGlobal(mangleBody(declaration->name));
  }

  llvm::Value *constant(const mir::core::Constant &value) {
    switch (value.kind) {
    case mir::core::ConstantKind::Integer:
      if (llvm::Type *type = llvmType(artifact_.context, value.type);
          type != nullptr && type->isIntegerTy())
        return llvm::ConstantInt::get(type, static_cast<std::uint64_t>(value.integer),
                                      value.integer < 0);
      return nullptr;
    case mir::core::ConstantKind::Boolean:
      return llvm::ConstantInt::get(llvm::Type::getInt1Ty(artifact_.context), value.boolean);
    case mir::core::ConstantKind::String: {
      llvm::Type *string_type = llvmType(artifact_.context, value.type);
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      if (string_type == nullptr || !string_type->isStructTy())
        return nullptr;
      llvm::Constant *data =
          llvm::ConstantPointerNull::get(llvm::PointerType::get(artifact_.context, 0));
      if (!value.string.empty()) {
        llvm::Constant *bytes = llvm::ConstantDataArray::getString(
            artifact_.context, llvm::StringRef(value.string.data(), value.string.size()), false);
        auto *storage =
            new llvm::GlobalVariable(*artifact_.module, bytes->getType(), true,
                                     llvm::GlobalValue::PrivateLinkage, bytes, ".lions.string");
        storage->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
        storage->setAlignment(llvm::Align(1));
        llvm::Constant *zero = llvm::ConstantInt::get(i64, 0);
        llvm::Constant *indices[] = {zero, zero};
        data = llvm::ConstantExpr::getInBoundsGetElementPtr(bytes->getType(), storage, indices);
      }
      return llvm::ConstantStruct::get(llvm::cast<llvm::StructType>(string_type),
                                       {data, llvm::ConstantInt::get(i64, value.string.size())});
    }
    case mir::core::ConstantKind::Aggregate:
      return nullptr;
    case mir::core::ConstantKind::Nil:
      if (value.type.shape == mir::core::TypeShape::Interface) {
        return llvm::ConstantAggregateZero::get(llvmType(artifact_.context, value.type));
      }
      if (value.type.shape == mir::core::TypeShape::Slice) {
        return llvm::ConstantAggregateZero::get(llvmType(artifact_.context, value.type));
      }
      return llvm::ConstantPointerNull::get(llvm::PointerType::get(artifact_.context, 0));
    case mir::core::ConstantKind::Zero:
      if (llvm::Type *type = llvmType(artifact_.context, value.type);
          type != nullptr && type->isSized()) {
        if (type->isIntegerTy())
          return llvm::ConstantInt::get(type, 0);
        if (type->isPointerTy())
          return llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(type));
        if (type->isAggregateType())
          return llvm::ConstantAggregateZero::get(type);
      }
      return nullptr;
    case mir::core::ConstantKind::Invalid:
      return nullptr;
    }
    return nullptr;
  }

  void emitGoPanic(panicabi::ReasonV1 reason, llvm::Value *value, llvm::Value *bound,
                   llvm::Value *runtime_status) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    const auto nativeInteger = [&](llvm::Value *input, llvm::Type *target,
                                   std::string_view name) -> llvm::Value * {
      if (input->getType() == target)
        return input;
      return builder_.CreateIntCast(input, target, true, llvm::Twine(name));
    };
    value = nativeInteger(value, i64, "go.panic.value");
    bound = nativeInteger(bound, i64, "go.panic.bound");
    runtime_status = nativeInteger(runtime_status, i32, "go.panic.status");

    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, i64, i64, i32, i32});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "go.panic.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, panicabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    builder_.CreateStore(llvm::ConstantInt::get(i32, sizeof(panicabi::FrameV1)),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, static_cast<std::uint32_t>(reason)),
                         builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(llvm::ConstantInt::get(i32, panicabi::SignedOperand),
                         builder_.CreateStructGEP(frame_type, frame, 3));
    builder_.CreateStore(value, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(bound, builder_.CreateStructGEP(frame_type, frame, 5));
    builder_.CreateStore(runtime_status, builder_.CreateStructGEP(frame_type, frame, 6));

    llvm::FunctionCallee declaration = artifact_.module->getOrInsertFunction(
        panicabi::providerSymbolV1,
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), {pointer}, false));
    auto *provider = llvm::cast<llvm::Function>(declaration.getCallee());
    provider->addFnAttr(llvm::Attribute::NoReturn);
    provider->addFnAttr(llvm::Attribute::Cold);
    builder_.CreateCall(provider, {frame});
    builder_.CreateUnreachable();
    ++artifact_.lowering_audit.runtime_declarations;
  }

  llvm::Value *placePointer(const mir::core::Place &place) {
    llvm::Value *address =
        place.kind == mir::core::PlaceKind::Local
            ? (place.local.isValid() && place.local.value() <= relocated_locals_.size() &&
                       relocated_locals_[place.local.value() - 1U] != nullptr
                   ? relocated_locals_[place.local.value() - 1U]
                   : static_cast<llvm::Value *>(localPointer(place.local)))
        : place.kind == mir::core::PlaceKind::Global
            ? static_cast<llvm::Value *>(globalPointer(place.global))
            : nullptr;
    if (address == nullptr)
      return nullptr;
    const mir::core::TypeRef *base_type = nullptr;
    if (place.kind == mir::core::PlaceKind::Local) {
      const mir::core::LocalDecl *local = source_.local(place.local);
      base_type = local == nullptr ? nullptr : &local->type;
    } else {
      const mir::core::GlobalDecl *global = source_.global(place.global);
      base_type = global == nullptr ? nullptr : &global->type;
    }
    if (base_type == nullptr)
      return nullptr;
    mir::core::TypeRef current = *base_type;
    for (const mir::core::Projection &projection : place.projections) {
      if (projection.kind == mir::core::ProjectionKind::Dereference) {
        llvm::Type *pointer_type = llvmType(artifact_.context, current);
        if (pointer_type == nullptr || !pointer_type->isPointerTy())
          return nullptr;
        address = builder_.CreateLoad(pointer_type, address, "deref.address");
      } else if (projection.kind == mir::core::ProjectionKind::Field) {
        auto *aggregate =
            llvm::dyn_cast_or_null<llvm::StructType>(llvmType(artifact_.context, current));
        if (aggregate == nullptr || projection.index >= aggregate->getNumElements())
          return nullptr;
        address = builder_.CreateStructGEP(aggregate, address, projection.index, "field.address");
      } else if (projection.kind == mir::core::ProjectionKind::Index) {
        llvm::Type *container_type = llvmType(artifact_.context, current);
        auto *slice_type = llvm::dyn_cast_or_null<llvm::StructType>(container_type);
        auto *array_type = llvm::dyn_cast_or_null<llvm::ArrayType>(container_type);
        llvm::Type *element_type = llvmType(artifact_.context, projection.result_type);
        if ((current.shape == mir::core::TypeShape::Slice &&
             (slice_type == nullptr || slice_type->getNumElements() != 3U)) ||
            (current.shape == mir::core::TypeShape::Array && array_type == nullptr) ||
            (current.shape != mir::core::TypeShape::Slice &&
             current.shape != mir::core::TypeShape::Array) ||
            element_type == nullptr)
          return nullptr;
        llvm::Value *data = address;
        llvm::Value *length =
            llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), current.array_length);
        if (current.shape == mir::core::TypeShape::Slice) {
          llvm::Value *slice = builder_.CreateLoad(slice_type, address, "slice.index.base");
          data = builder_.CreateExtractValue(slice, 0, "slice.index.data");
          length = builder_.CreateExtractValue(slice, 1, "slice.index.length");
        }
        llvm::Value *index = nullptr;
        if (projection.index_is_constant) {
          index = llvm::ConstantInt::getSigned(llvm::Type::getInt64Ty(artifact_.context),
                                               projection.constant_index);
        } else {
          const mir::core::LocalDecl *index_local = source_.local(projection.index_local);
          llvm::AllocaInst *index_storage = localPointer(projection.index_local);
          llvm::Type *index_type =
              index_local == nullptr ? nullptr : llvmType(artifact_.context, index_local->type);
          if (index_storage == nullptr || index_type == nullptr || !index_type->isIntegerTy())
            return nullptr;
          index = builder_.CreateLoad(index_type, index_storage, "slice.index");
          if (index_type != llvm::Type::getInt64Ty(artifact_.context)) {
            index = builder_.CreateIntCast(index, llvm::Type::getInt64Ty(artifact_.context),
                                           index_local->type.integer_signed, "slice.index.native");
          }
        }
        llvm::Function *function = builder_.GetInsertBlock()->getParent();
        llvm::BasicBlock *trap =
            llvm::BasicBlock::Create(artifact_.context, "index.bounds", function);
        llvm::BasicBlock *valid =
            llvm::BasicBlock::Create(artifact_.context, "index.valid", function);
        builder_.CreateCondBr(builder_.CreateICmpUGE(index, length, "index.out.of.bounds"), trap,
                              valid);
        builder_.SetInsertPoint(trap);
        emitGoPanic(panicabi::ReasonV1::Index, index, length,
                    llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                           panicabi::statusBounds));
        builder_.SetInsertPoint(valid);
        if (current.shape == mir::core::TypeShape::Array) {
          llvm::Value *zero = llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0);
          address = builder_.CreateGEP(array_type, data, {zero, index}, "index.address");
        } else {
          address = builder_.CreateGEP(element_type, data, index, "index.address");
        }
      } else {
        return nullptr;
      }
      current = projection.result_type;
    }
    return address;
  }

  llvm::Value *operand(const mir::core::Operand &value) {
    if (value.kind == mir::core::OperandKind::Constant) {
      return constant(value.constant);
    }
    llvm::Value *storage = placePointer(value.place);
    llvm::Type *type = llvmType(artifact_.context, value.place.type);
    return storage == nullptr || type == nullptr ? nullptr : builder_.CreateLoad(type, storage);
  }

  void emitDebugPrintFrame(debugprintabi::KindV1 kind, llvm::Value *bits, llvm::Value *data,
                           llvm::Value *length) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, i64, pointer, i64});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "debug.print.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, debugprintabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    builder_.CreateStore(llvm::ConstantInt::get(i32, sizeof(debugprintabi::FrameV1)),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, static_cast<std::uint32_t>(kind)),
                         builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(bits, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(data, builder_.CreateStructGEP(frame_type, frame, 5));
    builder_.CreateStore(length, builder_.CreateStructGEP(frame_type, frame, 6));

    llvm::FunctionCallee declaration = artifact_.module->getOrInsertFunction(
        debugprintabi::providerSymbolV1,
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), {pointer}, false));
    auto *provider = llvm::cast<llvm::Function>(declaration.getCallee());
    provider->addFnAttr(llvm::Attribute::NoUnwind);
    builder_.CreateCall(provider, {frame});
    ++artifact_.lowering_audit.runtime_declarations;
  }

  BackendStatus emitDebugPrintArgument(const mir::core::Operand &argument) {
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Value *bits = llvm::ConstantInt::get(i64, 0);
    llvm::Value *data = llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    llvm::Value *length = llvm::ConstantInt::get(i64, 0);
    llvm::Value *value = operand(argument);
    if (value == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR, "unsupported MIR debug print operand");
    }

    debugprintabi::KindV1 kind = debugprintabi::KindV1::String;
    switch (argument.type.shape) {
    case mir::core::TypeShape::String: {
      auto *string_type = llvm::dyn_cast<llvm::StructType>(value->getType());
      if (string_type == nullptr || string_type->getNumElements() != 2U) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MIR debug print string has an invalid machine layout");
      }
      data = builder_.CreateExtractValue(value, 0, "debug.print.string.data");
      length = builder_.CreateExtractValue(value, 1, "debug.print.string.length");
      break;
    }
    case mir::core::TypeShape::Int:
      if (!value->getType()->isIntegerTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MIR debug print integer has an invalid machine type");
      }
      kind = argument.type.integer_signed ? debugprintabi::KindV1::SignedInteger
                                          : debugprintabi::KindV1::UnsignedInteger;
      bits = builder_.CreateIntCast(value, i64, argument.type.integer_signed,
                                    "debug.print.integer.bits");
      break;
    case mir::core::TypeShape::Bool:
      if (!value->getType()->isIntegerTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MIR debug print boolean has an invalid machine type");
      }
      kind = debugprintabi::KindV1::Boolean;
      bits = builder_.CreateZExtOrTrunc(value, i64, "debug.print.boolean.bits");
      break;
    case mir::core::TypeShape::Pointer:
    case mir::core::TypeShape::UnsafePointer:
      if (!value->getType()->isPointerTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MIR debug print pointer has an invalid machine type");
      }
      kind = debugprintabi::KindV1::Pointer;
      bits = builder_.CreatePtrToInt(value, i64, "debug.print.pointer.bits");
      break;
    case mir::core::TypeShape::Void:
    case mir::core::TypeShape::Map:
    case mir::core::TypeShape::Slice:
    case mir::core::TypeShape::Array:
    case mir::core::TypeShape::Interface:
    case mir::core::TypeShape::Tuple:
    case mir::core::TypeShape::Aggregate:
    case mir::core::TypeShape::Invalid:
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MIR debug print argument has no v1 scalar encoding");
    }
    emitDebugPrintFrame(kind, bits, data, length);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus emitDebugPrint(const mir::core::Statement &statement) {
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    if (statement.print_newline && statement.arguments.size() > 1U) {
      llvm::Constant *space = llvm::ConstantDataArray::getString(artifact_.context, " ", false);
      if (privateConstant(mangleBody(source_.stable_name) + ".debug.print.space", space,
                          llvm::Align(1)) == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MIR debug print separator constant conflicts with package data");
      }
    }
    for (std::size_t index = 0; index < statement.arguments.size(); ++index) {
      if (statement.print_newline && index != 0U) {
        llvm::GlobalVariable *space = artifact_.module->getNamedGlobal(
            mangleBody(source_.stable_name) + ".debug.print.space");
        if (space == nullptr) {
          return failure(BackendErrorCode::UnsupportedMIR,
                         "MIR debug print separator constant is unavailable");
        }
        emitDebugPrintFrame(debugprintabi::KindV1::String, llvm::ConstantInt::get(i64, 0), space,
                            llvm::ConstantInt::get(i64, 1));
      }
      if (auto status = emitDebugPrintArgument(statement.arguments[index]); !status)
        return status;
    }
    if (statement.print_newline) {
      emitDebugPrintFrame(debugprintabi::KindV1::Newline, llvm::ConstantInt::get(i64, 0),
                          llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                          llvm::ConstantInt::get(i64, 0));
    }
    return BackendStatus::success(std::monostate{});
  }

  llvm::Value *checkedDivision(mir::core::BinaryOperator operation, llvm::Value *left,
                               llvm::Value *right, bool signed_integer) {
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *trap = llvm::BasicBlock::Create(artifact_.context, "div.zero", function);
    llvm::BasicBlock *nonzero =
        llvm::BasicBlock::Create(artifact_.context, "div.nonzero", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(right, llvm::ConstantInt::get(right->getType(), 0)),
                          trap, nonzero);
    builder_.SetInsertPoint(trap);
    builder_.CreateCall(
        llvm::Intrinsic::getOrInsertDeclaration(artifact_.module.get(), llvm::Intrinsic::trap));
    builder_.CreateUnreachable();
    builder_.SetInsertPoint(nonzero);
    if (!signed_integer) {
      return operation == mir::core::BinaryOperator::Divide
                 ? builder_.CreateUDiv(left, right, "udiv")
                 : builder_.CreateURem(left, right, "urem");
    }
    llvm::BasicBlock *overflow =
        llvm::BasicBlock::Create(artifact_.context, "div.overflow", function);
    llvm::BasicBlock *normal = llvm::BasicBlock::Create(artifact_.context, "div.normal", function);
    llvm::BasicBlock *done = llvm::BasicBlock::Create(artifact_.context, "div.done", function);
    llvm::Value *is_min = builder_.CreateICmpEQ(
        left,
        llvm::ConstantInt::getSigned(left->getType(), std::numeric_limits<std::int64_t>::min()));
    llvm::Value *is_minus_one =
        builder_.CreateICmpEQ(right, llvm::ConstantInt::getSigned(right->getType(), -1));
    builder_.CreateCondBr(builder_.CreateAnd(is_min, is_minus_one), overflow, normal);
    builder_.SetInsertPoint(normal);
    llvm::Value *ordinary = operation == mir::core::BinaryOperator::Divide
                                ? builder_.CreateSDiv(left, right, "div")
                                : builder_.CreateSRem(left, right, "rem");
    builder_.CreateBr(done);
    llvm::BasicBlock *normal_end = builder_.GetInsertBlock();
    builder_.SetInsertPoint(overflow);
    llvm::Value *overflow_value = operation == mir::core::BinaryOperator::Divide
                                      ? left
                                      : llvm::ConstantInt::get(left->getType(), 0);
    builder_.CreateBr(done);
    llvm::BasicBlock *overflow_end = builder_.GetInsertBlock();
    builder_.SetInsertPoint(done);
    llvm::PHINode *result = builder_.CreatePHI(left->getType(), 2, "div.safe");
    result->addIncoming(ordinary, normal_end);
    result->addIncoming(overflow_value, overflow_end);
    return result;
  }

  llvm::Value *stringSwitchBool(const mir::core::Rvalue &value, llvm::Value *input) {
    auto *string_type = llvm::dyn_cast<llvm::StructType>(input->getType());
    if (string_type == nullptr || string_type->getNumElements() != 2U || value.string_cases.empty())
      return nullptr;
    llvm::Value *data = builder_.CreateExtractValue(input, 0, "string.data");
    llvm::Value *length = builder_.CreateExtractValue(input, 1, "string.length");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *done =
        llvm::BasicBlock::Create(artifact_.context, "strswitch.done", function);
    std::vector<llvm::BasicBlock *> matches;
    matches.reserve(value.string_cases.size());
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    for (std::size_t case_index = 0; case_index < value.string_cases.size(); ++case_index) {
      const std::string &candidate = value.string_cases[case_index];
      llvm::BasicBlock *match =
          llvm::BasicBlock::Create(artifact_.context, "strswitch.match", function);
      llvm::BasicBlock *next =
          llvm::BasicBlock::Create(artifact_.context, "strswitch.next", function);
      builder_.CreateCondBr(
          builder_.CreateICmpEQ(length, llvm::ConstantInt::get(i64, candidate.size())), match,
          next);
      builder_.SetInsertPoint(match);
      llvm::Value *equal = llvm::ConstantInt::getTrue(artifact_.context);
      for (std::size_t byte_index = 0; byte_index < candidate.size(); ++byte_index) {
        llvm::Value *address = builder_.CreateInBoundsGEP(
            i8, data, llvm::ConstantInt::get(i64, byte_index), "strswitch.address");
        llvm::Value *byte = builder_.CreateLoad(i8, address, "strswitch.byte");
        llvm::Value *same = builder_.CreateICmpEQ(
            byte, llvm::ConstantInt::get(i8, static_cast<unsigned char>(candidate[byte_index])));
        equal = builder_.CreateAnd(equal, same, "strswitch.equal");
      }
      builder_.CreateCondBr(equal, done, next);
      matches.push_back(match);
      builder_.SetInsertPoint(next);
    }
    llvm::BasicBlock *fallback = builder_.GetInsertBlock();
    builder_.CreateBr(done);
    builder_.SetInsertPoint(done);
    llvm::PHINode *result = builder_.CreatePHI(llvm::Type::getInt1Ty(artifact_.context),
                                               matches.size() + 1U, "strswitch.result");
    for (llvm::BasicBlock *match : matches)
      result->addIncoming(llvm::ConstantInt::getBool(artifact_.context, value.string_case_result),
                          match);
    result->addIncoming(llvm::ConstantInt::getBool(artifact_.context, value.string_default_result),
                        fallback);
    return result;
  }

  llvm::Value *stringCompare(mir::core::BinaryOperator operation, llvm::Value *left,
                             llvm::Value *right) {
    auto *string_type = llvm::dyn_cast<llvm::StructType>(left->getType());
    if (string_type == nullptr || right->getType() != string_type ||
        string_type->getNumElements() != 2U)
      return nullptr;
    llvm::Value *left_data = builder_.CreateExtractValue(left, 0, "strcmp.left.data");
    llvm::Value *left_length = builder_.CreateExtractValue(left, 1, "strcmp.left.length");
    llvm::Value *right_data = builder_.CreateExtractValue(right, 0, "strcmp.right.data");
    llvm::Value *right_length = builder_.CreateExtractValue(right, 1, "strcmp.right.length");
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (left_length->getType() != i64 || right_length->getType() != i64)
      return nullptr;
    llvm::Value *common = builder_.CreateSelect(builder_.CreateICmpULT(left_length, right_length),
                                                left_length, right_length, "strcmp.common");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *origin = builder_.GetInsertBlock();
    llvm::BasicBlock *loop = llvm::BasicBlock::Create(artifact_.context, "strcmp.loop", function);
    llvm::BasicBlock *compare =
        llvm::BasicBlock::Create(artifact_.context, "strcmp.byte", function);
    llvm::BasicBlock *next = llvm::BasicBlock::Create(artifact_.context, "strcmp.next", function);
    llvm::BasicBlock *different =
        llvm::BasicBlock::Create(artifact_.context, "strcmp.different", function);
    llvm::BasicBlock *prefix =
        llvm::BasicBlock::Create(artifact_.context, "strcmp.prefix", function);
    llvm::BasicBlock *done = llvm::BasicBlock::Create(artifact_.context, "strcmp.done", function);
    builder_.CreateBr(loop);
    builder_.SetInsertPoint(loop);
    llvm::PHINode *index = builder_.CreatePHI(i64, 2, "strcmp.index");
    index->addIncoming(llvm::ConstantInt::get(i64, 0), origin);
    builder_.CreateCondBr(builder_.CreateICmpULT(index, common), compare, prefix);
    builder_.SetInsertPoint(compare);
    llvm::Value *left_address = builder_.CreateGEP(i8, left_data, index, "strcmp.left.address");
    llvm::Value *right_address = builder_.CreateGEP(i8, right_data, index, "strcmp.right.address");
    llvm::Value *left_byte = builder_.CreateLoad(i8, left_address, "strcmp.left.byte");
    llvm::Value *right_byte = builder_.CreateLoad(i8, right_address, "strcmp.right.byte");
    builder_.CreateCondBr(builder_.CreateICmpEQ(left_byte, right_byte), next, different);
    builder_.SetInsertPoint(next);
    llvm::Value *incremented =
        builder_.CreateAdd(index, llvm::ConstantInt::get(i64, 1), "strcmp.increment");
    builder_.CreateBr(loop);
    index->addIncoming(incremented, next);
    const auto predicate = [&](llvm::Value *lhs, llvm::Value *rhs) -> llvm::Value * {
      switch (operation) {
      case mir::core::BinaryOperator::Equal:
        return builder_.CreateICmpEQ(lhs, rhs);
      case mir::core::BinaryOperator::NotEqual:
        return builder_.CreateICmpNE(lhs, rhs);
      case mir::core::BinaryOperator::Less:
        return builder_.CreateICmpULT(lhs, rhs);
      case mir::core::BinaryOperator::LessEqual:
        return builder_.CreateICmpULE(lhs, rhs);
      case mir::core::BinaryOperator::Greater:
        return builder_.CreateICmpUGT(lhs, rhs);
      case mir::core::BinaryOperator::GreaterEqual:
        return builder_.CreateICmpUGE(lhs, rhs);
      default:
        return nullptr;
      }
    };
    builder_.SetInsertPoint(different);
    llvm::Value *different_result = predicate(left_byte, right_byte);
    if (different_result == nullptr)
      return nullptr;
    builder_.CreateBr(done);
    llvm::BasicBlock *different_end = builder_.GetInsertBlock();
    builder_.SetInsertPoint(prefix);
    llvm::Value *prefix_result = predicate(left_length, right_length);
    if (prefix_result == nullptr)
      return nullptr;
    builder_.CreateBr(done);
    llvm::BasicBlock *prefix_end = builder_.GetInsertBlock();
    builder_.SetInsertPoint(done);
    llvm::PHINode *result =
        builder_.CreatePHI(llvm::Type::getInt1Ty(artifact_.context), 2, "strcmp.result");
    result->addIncoming(different_result, different_end);
    result->addIncoming(prefix_result, prefix_end);
    return result;
  }

  llvm::Value *stringIndex(const mir::core::Rvalue &value, llvm::Value *input, llvm::Value *index) {
    auto *string_type = llvm::dyn_cast<llvm::StructType>(input->getType());
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (string_type == nullptr || string_type->getNumElements() != 2U ||
        !index->getType()->isIntegerTy() || value.operands.size() != 2U)
      return nullptr;
    if (index->getType() != i64)
      index = builder_.CreateIntCast(index, i64, value.operands[1].type.integer_signed,
                                     "string.index.native");
    llvm::Value *data = builder_.CreateExtractValue(input, 0, "string.index.data");
    llvm::Value *length = builder_.CreateExtractValue(input, 1, "string.index.length");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *trap =
        llvm::BasicBlock::Create(artifact_.context, "string.index.bounds", function);
    llvm::BasicBlock *valid =
        llvm::BasicBlock::Create(artifact_.context, "string.index.valid", function);
    builder_.CreateCondBr(builder_.CreateICmpUGE(index, length, "string.index.out.of.bounds"), trap,
                          valid);
    builder_.SetInsertPoint(trap);
    emitGoPanic(
        panicabi::ReasonV1::Index, index, length,
        llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), panicabi::statusBounds));
    builder_.SetInsertPoint(valid);
    llvm::Value *address = builder_.CreateInBoundsGEP(i8, data, index, "string.index.address");
    return builder_.CreateLoad(i8, address, "string.index.byte");
  }

  llvm::Value *rvalue(const mir::core::Rvalue &value) {
    std::vector<llvm::Value *> operands;
    for (const mir::core::Operand &input : value.operands) {
      llvm::Value *lowered = operand(input);
      if (lowered == nullptr) {
        return nullptr;
      }
      operands.push_back(lowered);
    }
    switch (value.kind) {
    case mir::core::RvalueKind::Use:
      return operands.empty() ? nullptr : operands[0];
    case mir::core::RvalueKind::Unary:
      if (operands.size() != 1) {
        return nullptr;
      }
      switch (value.unary) {
      case mir::core::UnaryOperator::Negate:
        return builder_.CreateNeg(operands[0], "neg", false);
      case mir::core::UnaryOperator::LogicalNot:
      case mir::core::UnaryOperator::BitwiseNot:
        return builder_.CreateNot(operands[0], "not");
      }
      return nullptr;
    case mir::core::RvalueKind::Binary:
    case mir::core::RvalueKind::CheckedBinary:
      if (operands.size() != 2) {
        return nullptr;
      }
      if (value.operands[0].type.shape == mir::core::TypeShape::String)
        return stringCompare(value.binary, operands[0], operands[1]);
      switch (value.binary) {
      case mir::core::BinaryOperator::Add:
        return builder_.CreateAdd(operands[0], operands[1], "add", false, false);
      case mir::core::BinaryOperator::Subtract:
        return builder_.CreateSub(operands[0], operands[1], "sub", false, false);
      case mir::core::BinaryOperator::Multiply:
        return builder_.CreateMul(operands[0], operands[1], "mul", false, false);
      case mir::core::BinaryOperator::Divide:
      case mir::core::BinaryOperator::Remainder:
        return checkedDivision(value.binary, operands[0], operands[1],
                               value.operands[0].type.integer_signed);
      case mir::core::BinaryOperator::Equal:
        return builder_.CreateICmpEQ(operands[0], operands[1], "eq");
      case mir::core::BinaryOperator::NotEqual:
        return builder_.CreateICmpNE(operands[0], operands[1], "ne");
      case mir::core::BinaryOperator::Less:
        return value.operands[0].type.integer_signed
                   ? builder_.CreateICmpSLT(operands[0], operands[1], "lt")
                   : builder_.CreateICmpULT(operands[0], operands[1], "ult");
      case mir::core::BinaryOperator::LessEqual:
        return value.operands[0].type.integer_signed
                   ? builder_.CreateICmpSLE(operands[0], operands[1], "le")
                   : builder_.CreateICmpULE(operands[0], operands[1], "ule");
      case mir::core::BinaryOperator::Greater:
        return value.operands[0].type.integer_signed
                   ? builder_.CreateICmpSGT(operands[0], operands[1], "gt")
                   : builder_.CreateICmpUGT(operands[0], operands[1], "ugt");
      case mir::core::BinaryOperator::GreaterEqual:
        return value.operands[0].type.integer_signed
                   ? builder_.CreateICmpSGE(operands[0], operands[1], "ge")
                   : builder_.CreateICmpUGE(operands[0], operands[1], "uge");
      case mir::core::BinaryOperator::LogicalAnd:
        return builder_.CreateAnd(operands[0], operands[1], "and");
      case mir::core::BinaryOperator::LogicalOr:
        return builder_.CreateOr(operands[0], operands[1], "or");
      case mir::core::BinaryOperator::BitwiseAnd:
        return builder_.CreateAnd(operands[0], operands[1], "bit.and");
      case mir::core::BinaryOperator::BitwiseAndNot:
        return builder_.CreateAnd(operands[0], builder_.CreateNot(operands[1]), "bit.andnot");
      case mir::core::BinaryOperator::BitwiseOr:
        return builder_.CreateOr(operands[0], operands[1], "bit.or");
      case mir::core::BinaryOperator::BitwiseXor:
        return builder_.CreateXor(operands[0], operands[1], "xor");
      case mir::core::BinaryOperator::ShiftRight:
        return value.operands[0].type.integer_signed
                   ? builder_.CreateAShr(operands[0], operands[1], "ashr")
                   : builder_.CreateLShr(operands[0], operands[1], "lshr");
      case mir::core::BinaryOperator::ShiftLeft:
        return builder_.CreateShl(operands[0], operands[1], "shl");
      }
      return nullptr;
    case mir::core::RvalueKind::Convert:
      if (operands.size() != 1) {
        return nullptr;
      }
      if (operands[0]->getType() == llvmType(artifact_.context, value.type)) {
        return operands[0];
      }
      if (value.type.shape == mir::core::TypeShape::Int && operands[0]->getType()->isIntegerTy()) {
        return builder_.CreateIntCast(operands[0], llvmType(artifact_.context, value.type),
                                      value.operands[0].type.integer_signed, "int.convert");
      }
      if (value.type.shape == mir::core::TypeShape::Bool) {
        return builder_.CreateICmpNE(operands[0],
                                     llvm::ConstantInt::get(operands[0]->getType(), 0));
      }
      if (value.type.shape == mir::core::TypeShape::Int && operands[0]->getType()->isIntegerTy(1)) {
        return builder_.CreateZExt(operands[0], llvm::Type::getInt64Ty(artifact_.context));
      }
      if (value.type.shape == mir::core::TypeShape::Int && operands[0]->getType()->isPointerTy()) {
        return builder_.CreatePtrToInt(operands[0], llvm::Type::getInt64Ty(artifact_.context));
      }
      if ((value.type.shape == mir::core::TypeShape::Pointer ||
           value.type.shape == mir::core::TypeShape::UnsafePointer) &&
          operands[0]->getType()->isIntegerTy()) {
        return builder_.CreateIntToPtr(operands[0], llvmType(artifact_.context, value.type));
      }
      if ((value.type.shape == mir::core::TypeShape::Pointer ||
           value.type.shape == mir::core::TypeShape::UnsafePointer) &&
          operands[0]->getType()->isPointerTy()) {
        return operands[0];
      }
      return nullptr;
    case mir::core::RvalueKind::StringSwitchBool:
      return operands.size() == 1U ? stringSwitchBool(value, operands[0]) : nullptr;
    case mir::core::RvalueKind::StringIndex:
      return operands.size() == 2U ? stringIndex(value, operands[0], operands[1]) : nullptr;
    case mir::core::RvalueKind::StringFromBytes: {
      llvm::Type *string_type = llvmType(artifact_.context, value.type);
      if (operands.size() != 1U || string_type == nullptr || !string_type->isStructTy() ||
          value.operands[0].type.shape != mir::core::TypeShape::Slice)
        return nullptr;
      llvm::Value *string = llvm::UndefValue::get(string_type);
      string = builder_.CreateInsertValue(
          string, builder_.CreateExtractValue(operands[0], 0, "string.bytes.data"), 0,
          "string.data");
      return builder_.CreateInsertValue(
          string, builder_.CreateExtractValue(operands[0], 1, "string.bytes.length"), 1,
          "string.length");
    }
    case mir::core::RvalueKind::AddressOf:
      return placePointer(value.address_source);
    case mir::core::RvalueKind::Length:
      if (operands.size() != 1U)
        return nullptr;
      if (value.operands[0].type.shape == mir::core::TypeShape::Array)
        return llvm::ConstantInt::get(llvmType(artifact_.context, value.type),
                                      value.operands[0].type.array_length);
      if (value.operands[0].type.shape == mir::core::TypeShape::String ||
          value.operands[0].type.shape == mir::core::TypeShape::Slice)
        return builder_.CreateExtractValue(operands[0], 1, "length");
      return nullptr;
    case mir::core::RvalueKind::Capacity:
      if (operands.size() != 1U || value.operands[0].type.shape != mir::core::TypeShape::Slice)
        return nullptr;
      return builder_.CreateExtractValue(operands[0], 2, "capacity");
    case mir::core::RvalueKind::SliceFromArray: {
      const mir::core::TypeRef *array_type =
          value.address_source.type.shape == mir::core::TypeShape::Array
              ? &value.address_source.type
          : value.address_source.type.shape == mir::core::TypeShape::Pointer &&
                  value.address_source.type.element_shape == mir::core::TypeShape::Array &&
                  value.address_source.type.element_types.size() == 1U
              ? &value.address_source.type.element_types.front()
              : nullptr;
      llvm::Value *storage = placePointer(value.address_source);
      llvm::Value *data = storage;
      llvm::Type *slice_type = llvmType(artifact_.context, value.type);
      llvm::Type *length_type = llvm::Type::getInt64Ty(artifact_.context);
      if (storage == nullptr || slice_type == nullptr || array_type == nullptr)
        return nullptr;
      if (value.address_source.type.shape == mir::core::TypeShape::Pointer) {
        llvm::Type *pointer_type = llvmType(artifact_.context, value.address_source.type);
        if (pointer_type == nullptr || !pointer_type->isPointerTy())
          return nullptr;
        data = builder_.CreateLoad(pointer_type, storage, "slice.array.pointer");
      }
      llvm::Value *slice = llvm::UndefValue::get(slice_type);
      slice = builder_.CreateInsertValue(slice, data, 0, "slice.data");
      llvm::Value *length = llvm::ConstantInt::get(length_type, array_type->array_length);
      slice = builder_.CreateInsertValue(slice, length, 1, "slice.length");
      return builder_.CreateInsertValue(slice, length, 2, "slice.capacity");
    }
    case mir::core::RvalueKind::SliceFromPointer: {
      if (operands.size() != 2U || value.operands[0].type.shape != mir::core::TypeShape::Pointer ||
          value.operands[1].type.shape != mir::core::TypeShape::Int ||
          value.type.shape != mir::core::TypeShape::Slice)
        return nullptr;
      llvm::Type *slice_type = llvmType(artifact_.context, value.type);
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      if (slice_type == nullptr || !slice_type->isStructTy() ||
          !operands[0]->getType()->isPointerTy() || !operands[1]->getType()->isIntegerTy())
        return nullptr;
      llvm::Value *length =
          operands[1]->getType() == i64
              ? operands[1]
              : builder_.CreateIntCast(operands[1], i64, value.operands[1].type.integer_signed,
                                       "unsafe.slice.native.length");
      llvm::Function *function = builder_.GetInsertBlock()->getParent();
      llvm::BasicBlock *negative =
          llvm::BasicBlock::Create(artifact_.context, "unsafe.slice.negative", function);
      llvm::BasicBlock *nil_check =
          llvm::BasicBlock::Create(artifact_.context, "unsafe.slice.nil.check", function);
      llvm::BasicBlock *nil_pointer =
          llvm::BasicBlock::Create(artifact_.context, "unsafe.slice.nil", function);
      llvm::BasicBlock *valid =
          llvm::BasicBlock::Create(artifact_.context, "unsafe.slice.valid", function);
      builder_.CreateCondBr(builder_.CreateICmpSLT(length, llvm::ConstantInt::get(i64, 0),
                                                   "unsafe.slice.length.negative"),
                            negative, nil_check);
      builder_.SetInsertPoint(negative);
      emitGoPanic(panicabi::ReasonV1::MakeSliceLength, length, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                         panicabi::statusBounds));
      builder_.SetInsertPoint(nil_check);
      llvm::Value *nil_with_length = builder_.CreateAnd(
          builder_.CreateICmpEQ(operands[0],
                                llvm::ConstantPointerNull::get(
                                    llvm::cast<llvm::PointerType>(operands[0]->getType()))),
          builder_.CreateICmpNE(length, llvm::ConstantInt::get(i64, 0)),
          "unsafe.slice.nil.with.length");
      builder_.CreateCondBr(nil_with_length, nil_pointer, valid);
      builder_.SetInsertPoint(nil_pointer);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, length, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                         panicabi::statusInvalidArgument));
      builder_.SetInsertPoint(valid);
      llvm::Value *slice = llvm::UndefValue::get(slice_type);
      slice = builder_.CreateInsertValue(slice, operands[0], 0, "unsafe.slice.data");
      slice = builder_.CreateInsertValue(slice, length, 1, "unsafe.slice.length");
      return builder_.CreateInsertValue(slice, length, 2, "unsafe.slice.capacity");
    }
    case mir::core::RvalueKind::Reslice: {
      const std::size_t expected = 1U + (value.slice_has_low ? 1U : 0U) +
                                   (value.slice_has_high ? 1U : 0U) +
                                   (value.slice_has_max ? 1U : 0U);
      const bool string_sequence =
          !value.operands.empty() &&
          value.operands.front().type.shape == mir::core::TypeShape::String &&
          value.type.shape == mir::core::TypeShape::String && !value.slice_has_max;
      llvm::Type *slice_type = llvmType(artifact_.context, value.type);
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      mir::core::TypeRef element_type_ref{value.type.element_id, value.type.element_shape};
      element_type_ref.integer_bits = value.type.element_integer_bits;
      element_type_ref.integer_signed = value.type.element_integer_signed;
      if (!value.type.element_types.empty())
        element_type_ref = value.type.element_types.front();
      llvm::Type *element_type = string_sequence ? llvm::Type::getInt8Ty(artifact_.context)
                                                 : llvmType(artifact_.context, element_type_ref);
      if (operands.size() != expected || slice_type == nullptr || element_type == nullptr ||
          element_type->isVoidTy() ||
          (value.operands.front().type.shape != mir::core::TypeShape::Slice && !string_sequence))
        return nullptr;
      llvm::Value *data = builder_.CreateExtractValue(operands.front(), 0, "reslice.data");
      llvm::Value *length = builder_.CreateExtractValue(operands.front(), 1, "reslice.length");
      llvm::Value *capacity =
          string_sequence ? length
                          : builder_.CreateExtractValue(operands.front(), 2, "reslice.capacity");
      std::size_t bound_index = 1U;
      llvm::Value *low = llvm::ConstantInt::get(i64, 0);
      llvm::Value *high = length;
      llvm::Value *maximum = capacity;
      const auto nativeBound = [&](llvm::Value *bound,
                                   const mir::core::TypeRef &bound_type) -> llvm::Value * {
        return bound->getType() == i64
                   ? bound
                   : builder_.CreateIntCast(bound, i64, bound_type.integer_signed,
                                            "reslice.native.bound");
      };
      if (value.slice_has_low) {
        low = nativeBound(operands[bound_index], value.operands[bound_index].type);
        ++bound_index;
      }
      if (value.slice_has_high) {
        high = nativeBound(operands[bound_index], value.operands[bound_index].type);
        ++bound_index;
      }
      if (value.slice_has_max)
        maximum = nativeBound(operands[bound_index], value.operands[bound_index].type);
      llvm::Function *function = builder_.GetInsertBlock()->getParent();
      llvm::BasicBlock *maximum_trap =
          llvm::BasicBlock::Create(artifact_.context, "reslice.maximum.bounds", function);
      llvm::BasicBlock *high_trap =
          llvm::BasicBlock::Create(artifact_.context, "reslice.high.bounds", function);
      llvm::BasicBlock *high_check =
          llvm::BasicBlock::Create(artifact_.context, "reslice.high.check", function);
      llvm::BasicBlock *low_check =
          llvm::BasicBlock::Create(artifact_.context, "reslice.low.check", function);
      llvm::BasicBlock *low_trap =
          llvm::BasicBlock::Create(artifact_.context, "reslice.low.bounds", function);
      llvm::BasicBlock *valid =
          llvm::BasicBlock::Create(artifact_.context, "reslice.valid", function);
      builder_.CreateCondBr(builder_.CreateICmpUGT(maximum, capacity), maximum_trap, high_check);
      builder_.SetInsertPoint(maximum_trap);
      emitGoPanic(panicabi::ReasonV1::SliceHigh, maximum, capacity,
                  llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                         panicabi::statusBounds));
      builder_.SetInsertPoint(high_check);
      builder_.CreateCondBr(builder_.CreateICmpUGT(high, maximum), high_trap, low_check);
      builder_.SetInsertPoint(high_trap);
      emitGoPanic(panicabi::ReasonV1::SliceHigh, high, maximum,
                  llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                         panicabi::statusBounds));
      builder_.SetInsertPoint(low_check);
      builder_.CreateCondBr(builder_.CreateICmpUGT(low, high), low_trap, valid);
      builder_.SetInsertPoint(low_trap);
      emitGoPanic(panicabi::ReasonV1::SliceLow, low, high,
                  llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context),
                                         panicabi::statusBounds));
      builder_.SetInsertPoint(valid);
      llvm::Value *result = llvm::UndefValue::get(slice_type);
      result = builder_.CreateInsertValue(
          result, builder_.CreateGEP(element_type, data, low, "reslice.offset"), 0,
          "reslice.new.data");
      result = builder_.CreateInsertValue(result, builder_.CreateSub(high, low), 1,
                                          "reslice.new.length");
      if (string_sequence)
        return result;
      return builder_.CreateInsertValue(result, builder_.CreateSub(maximum, low), 2,
                                        "reslice.new.capacity");
    }
    case mir::core::RvalueKind::CopyBytes: {
      if (operands.size() != 2U)
        return nullptr;
      llvm::Value *destination = builder_.CreateExtractValue(operands[0], 0, "copy.destination");
      llvm::Value *destination_length =
          builder_.CreateExtractValue(operands[0], 1, "copy.destination.length");
      llvm::Value *source = builder_.CreateExtractValue(operands[1], 0, "copy.source");
      llvm::Value *source_length =
          builder_.CreateExtractValue(operands[1], 1, "copy.source.length");
      llvm::Value *count =
          builder_.CreateSelect(builder_.CreateICmpULT(destination_length, source_length),
                                destination_length, source_length, "copy.count");
      builder_.CreateMemMove(destination, llvm::MaybeAlign(1), source, llvm::MaybeAlign(1), count);
      llvm::Type *result_type = llvmType(artifact_.context, value.type);
      return count->getType() == result_type
                 ? count
                 : builder_.CreateIntCast(count, result_type, false, "copy.result");
    }
    case mir::core::RvalueKind::CopySlice: {
      if (operands.size() != 2U ||
          value.operands[0].type.element_shape != mir::core::TypeShape::Int) {
        return nullptr;
      }
      const std::uint8_t element_bits = value.operands[0].type.element_integer_bits;
      if (element_bits != 8U && element_bits != 16U && element_bits != 32U && element_bits != 64U) {
        return nullptr;
      }
      llvm::Value *destination =
          builder_.CreateExtractValue(operands[0], 0, "slice.copy.destination");
      llvm::Value *destination_length =
          builder_.CreateExtractValue(operands[0], 1, "slice.copy.destination.length");
      llvm::Value *source = builder_.CreateExtractValue(operands[1], 0, "slice.copy.source");
      llvm::Value *source_length =
          builder_.CreateExtractValue(operands[1], 1, "slice.copy.source.length");
      llvm::Value *count =
          builder_.CreateSelect(builder_.CreateICmpULT(destination_length, source_length),
                                destination_length, source_length, "slice.copy.count");
      llvm::Value *bytes = count;
      if (element_bits != 8U) {
        bytes =
            builder_.CreateMul(count, llvm::ConstantInt::get(count->getType(), element_bits / 8U),
                               "slice.copy.bytes", false, false);
      }
      builder_.CreateMemMove(destination, llvm::MaybeAlign(1), source, llvm::MaybeAlign(1), bytes);
      llvm::Type *result_type = llvmType(artifact_.context, value.type);
      return count->getType() == result_type
                 ? count
                 : builder_.CreateIntCast(count, result_type, false, "slice.copy.result");
    }
    case mir::core::RvalueKind::Aggregate: {
      llvm::Type *aggregate_type = llvmType(artifact_.context, value.type);
      auto *structure = llvm::dyn_cast_or_null<llvm::StructType>(aggregate_type);
      if (structure == nullptr || structure->getNumElements() != operands.size())
        return nullptr;
      llvm::Value *result = llvm::UndefValue::get(structure);
      for (std::size_t index = 0; index < operands.size(); ++index) {
        if (structure->getElementType(index) != operands[index]->getType())
          return nullptr;
        result = builder_.CreateInsertValue(result, operands[index], index, "aggregate.field");
      }
      return result;
    }
    case mir::core::RvalueKind::Tuple:
      return nullptr;
    }
    return nullptr;
  }

  bool assignmentNeedsTypedCopy(const mir::core::Place &destination) const noexcept {
    if (knownPointerFree(destination.type))
      return false;
    // A plain local is stack storage and is covered by the physical/semantic
    // stack maps.  Projected and global destinations may denote managed heap
    // storage, so conservatively use Runtime's typed copy.  Runtime performs
    // the active-mark write barrier and also accepts unmanaged destinations.
    return destination.kind == mir::core::PlaceKind::Global || !destination.projections.empty();
  }

  bool emitTypedAssignment(llvm::Value *value, llvm::Value *destination,
                           const mir::core::TypeRef &type) {
    llvm::GlobalVariable *descriptor = typeDescriptor(type, {});
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (value == nullptr || destination == nullptr || descriptor == nullptr ||
        !value->getType()->isSized())
      return false;

    llvm::AllocaInst *source =
        builder_.CreateAlloca(value->getType(), nullptr, "typed.assignment.source");
    builder_.CreateStore(value, source);
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {header_type, pointer, pointer, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "typed.assignment.frame");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 1),
                         builder_.CreateStructGEP(header_type, header, 2));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(destination, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(source, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtimeSymbol(mir::core::RuntimeOp::TypedCopy),
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), {pointer}, false));
    builder_.CreateCall(provider, {frame});
    ++artifact_.lowering_audit.runtime_declarations;
    return true;
  }

  BackendStatus lowerStatement(const mir::core::Statement &statement) {
    switch (statement.kind) {
    case mir::core::StatementKind::StorageLive:
    case mir::core::StatementKind::StorageDead:
    case mir::core::StatementKind::Nop:
      return BackendStatus::success(std::monostate{});
    case mir::core::StatementKind::Evaluate:
      if (rvalue(statement.value) == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "unsupported MIR rvalue in evaluate statement");
      }
      return BackendStatus::success(std::monostate{});
    case mir::core::StatementKind::DebugPrint:
      return emitDebugPrint(statement);
    case mir::core::StatementKind::Assign: {
      if (statement.destination.kind == mir::core::PlaceKind::Discard) {
        return rvalue(statement.value) == nullptr
                   ? failure(BackendErrorCode::UnsupportedMIR, "unsupported discarded MIR rvalue")
                   : BackendStatus::success(std::monostate{});
      }
      llvm::Value *lowered = rvalue(statement.value);
      llvm::Value *destination = placePointer(statement.destination);
      if (lowered == nullptr || destination == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "unsupported MIR assignment operand/place");
      }
      if (assignmentNeedsTypedCopy(statement.destination)) {
        if (!emitTypedAssignment(lowered, destination, statement.destination.type)) {
          return failure(BackendErrorCode::UnsupportedMIR,
                         "pointer-bearing MIR assignment requires typed-copy lowering");
        }
      } else {
        builder_.CreateStore(lowered, destination);
      }
      return BackendStatus::success(std::monostate{});
    }
    }
    return failure(BackendErrorCode::UnsupportedMIR, "unknown MIR statement kind");
  }

  llvm::BasicBlock *edgeTarget(const mir::core::Edge &edge) const {
    return edge.target.isValid() && edge.target.value() <= blocks_.size()
               ? blocks_[edge.target.value() - 1U]
               : nullptr;
  }

  bool sliceAllocationHasNoFollowingSafepoint(
      const mir::core::Terminator &allocation) const {
    const mir::core::BasicBlock *allocation_block = nullptr;
    for (const mir::core::BasicBlock &block : source_.blocks) {
      if (&block.terminator == &allocation) {
        allocation_block = &block;
        break;
      }
    }
    if (allocation_block == nullptr)
      return false;
    std::vector<bool> visited(source_.blocks.size(), false);
    std::function<bool(mir::core::BasicBlockID)> safe =
        [&](mir::core::BasicBlockID current) -> bool {
      if (!current.isValid() || current.value() > source_.blocks.size())
        return false;
      if (visited[current.value() - 1U])
        return true;
      visited[current.value() - 1U] = true;
      const mir::core::BasicBlock *block = source_.block(current);
      if (block == nullptr)
        return false;
      const mir::core::Terminator &terminator = block->terminator;
      // Pointer-bearing stack backing is deliberately admitted only when no
      // later operation can enter the runtime, call unknown code or unwind.
      // This keeps every pointer stored in the backing observable only within
      // the current frame, without adding dynamic GC-root registration.
      if (terminator.kind == mir::core::TerminatorKind::Runtime ||
          terminator.kind == mir::core::TerminatorKind::Call ||
          terminator.kind == mir::core::TerminatorKind::Panic)
        return false;
      return std::all_of(terminator.edges.begin(), terminator.edges.end(),
                         [&](const mir::core::Edge &edge) { return safe(edge.target); });
    };
    for (const mir::core::Edge &edge : allocation.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal && !safe(edge.target))
        return false;
    }
    return true;
  }

  bool sliceAllocationCanUseStack(const mir::core::Terminator &allocation,
                                  bool allow_containment = true) const {
    if (allocation.destinations.size() != 1U ||
        allocation.destinations.front().kind != mir::core::PlaceKind::Local ||
        !allocation.destinations.front().projections.empty()) {
      return false;
    }
    const mir::core::LocalID allocation_local = allocation.destinations.front().local;
    const mir::core::BasicBlock *allocation_block = nullptr;
    for (const mir::core::BasicBlock &block : source_.blocks) {
      if (&block.terminator == &allocation) {
        allocation_block = &block;
        break;
      }
    }
    if (allocation_block == nullptr)
      return false;

    // A dynamic alloca is valid for a function-scoped object only when its
    // allocation block cannot repeat. Otherwise each loop trip would retain a
    // new stack span until function return.
    const auto reaches_allocation = [&](mir::core::BasicBlockID start) {
      std::vector<bool> visited(source_.blocks.size(), false);
      std::function<bool(mir::core::BasicBlockID)> visit =
          [&](mir::core::BasicBlockID current) -> bool {
        if (!current.isValid() || current.value() > source_.blocks.size())
          return false;
        if (current == allocation_block->id)
          return true;
        if (visited[current.value() - 1U])
          return false;
        visited[current.value() - 1U] = true;
        const mir::core::BasicBlock *block = source_.block(current);
        if (block == nullptr)
          return false;
        return std::any_of(block->terminator.edges.begin(), block->terminator.edges.end(),
                           [&](const mir::core::Edge &edge) { return visit(edge.target); });
      };
      return visit(start);
    };
    if (std::any_of(allocation_block->terminator.edges.begin(),
                    allocation_block->terminator.edges.end(),
                    [&](const mir::core::Edge &edge) { return reaches_allocation(edge.target); })) {
      return false;
    }

    std::set<mir::core::LocalID> aliases{allocation_local};
    const auto shell_place = [&](const mir::core::Place &place) {
      return place.kind == mir::core::PlaceKind::Local && place.projections.empty() &&
             aliases.find(place.local) != aliases.end();
    };
    const auto shell_operand = [&](const mir::core::Operand &operand) {
      return operand.kind != mir::core::OperandKind::Constant && shell_place(operand.place);
    };
    bool changed = true;
    while (changed) {
      changed = false;
      for (const mir::core::BasicBlock &block : source_.blocks) {
        for (const mir::core::Statement &statement : block.statements) {
          if (statement.kind != mir::core::StatementKind::Assign ||
              statement.destination.kind != mir::core::PlaceKind::Local ||
              !statement.destination.projections.empty() ||
              statement.destination.type.shape != mir::core::TypeShape::Slice ||
              (statement.value.kind != mir::core::RvalueKind::Use &&
               statement.value.kind != mir::core::RvalueKind::Reslice) ||
              !std::any_of(statement.value.operands.begin(), statement.value.operands.end(),
                           shell_operand)) {
            continue;
          }
          changed |= aliases.insert(statement.destination.local).second;
        }
      }
    }
    for (mir::core::LocalID alias : aliases) {
      const mir::core::LocalDecl *local = source_.local(alias);
      if (local == nullptr || local->role == mir::core::LocalRole::Return)
        return false;
    }

    const auto based_on_allocation = [&](const mir::core::Place &place) {
      return place.kind == mir::core::PlaceKind::Local &&
             aliases.find(place.local) != aliases.end();
    };
    const auto later_local_slice_contains = [&](mir::core::LocalID container_local) {
      const mir::core::LocalDecl *container = source_.local(container_local);
      if (container == nullptr || container->type.shape != mir::core::TypeShape::Slice)
        return false;
      for (const mir::core::BasicBlock &candidate : source_.blocks) {
        if (candidate.id.value() <= allocation_block->id.value() ||
            candidate.terminator.kind != mir::core::TerminatorKind::Runtime ||
            candidate.terminator.runtime_op != mir::core::RuntimeOp::Allocate ||
            candidate.terminator.destinations.size() != 1U)
          continue;
        const mir::core::Place &candidate_destination =
            candidate.terminator.destinations.front();
        if (candidate_destination.kind != mir::core::PlaceKind::Local ||
            !candidate_destination.projections.empty() ||
            candidate_destination.type.shape != mir::core::TypeShape::Slice)
          continue;
        std::set<mir::core::LocalID> candidate_aliases{candidate_destination.local};
        bool alias_changed = true;
        while (alias_changed) {
          alias_changed = false;
          for (const mir::core::BasicBlock &alias_block : source_.blocks) {
            for (const mir::core::Statement &alias_statement : alias_block.statements) {
              if (alias_statement.kind != mir::core::StatementKind::Assign ||
                  alias_statement.destination.kind != mir::core::PlaceKind::Local ||
                  !alias_statement.destination.projections.empty() ||
                  alias_statement.destination.type.shape != mir::core::TypeShape::Slice ||
                  (alias_statement.value.kind != mir::core::RvalueKind::Use &&
                   alias_statement.value.kind != mir::core::RvalueKind::Reslice) ||
                  alias_statement.value.operands.size() != 1U)
                continue;
              const mir::core::Operand &source = alias_statement.value.operands.front();
              if (source.kind == mir::core::OperandKind::Constant ||
                  source.place.kind != mir::core::PlaceKind::Local ||
                  !source.place.projections.empty() ||
                  candidate_aliases.find(source.place.local) == candidate_aliases.end())
                continue;
              alias_changed |= candidate_aliases.insert(alias_statement.destination.local).second;
            }
          }
        }
        if (candidate_aliases.find(container_local) != candidate_aliases.end() &&
            sliceAllocationCanUseStack(candidate.terminator, false) &&
            sliceAllocationHasNoFollowingSafepoint(candidate.terminator))
          return true;
      }
      return false;
    };
    for (const mir::core::BasicBlock &block : source_.blocks) {
      for (const mir::core::Statement &statement : block.statements) {
        if (statement.kind == mir::core::StatementKind::DebugPrint &&
            std::any_of(statement.arguments.begin(), statement.arguments.end(), shell_operand)) {
          return false;
        }
        if (statement.kind != mir::core::StatementKind::Assign &&
            statement.kind != mir::core::StatementKind::Evaluate) {
          continue;
        }
        if (statement.value.kind == mir::core::RvalueKind::AddressOf &&
            based_on_allocation(statement.value.address_source)) {
          return false;
        }
        const bool uses_shell = std::any_of(statement.value.operands.begin(),
                                            statement.value.operands.end(), shell_operand);
        if (uses_shell) {
          const bool propagates_alias =
              statement.kind == mir::core::StatementKind::Assign &&
              statement.destination.kind == mir::core::PlaceKind::Local &&
              statement.destination.projections.empty() &&
              aliases.find(statement.destination.local) != aliases.end() &&
              (statement.value.kind == mir::core::RvalueKind::Use ||
               statement.value.kind == mir::core::RvalueKind::Reslice);
          const bool observes_locally = statement.value.kind == mir::core::RvalueKind::Length ||
                                        statement.value.kind == mir::core::RvalueKind::Capacity ||
                                        statement.value.kind == mir::core::RvalueKind::CopyBytes ||
                                        statement.value.kind == mir::core::RvalueKind::CopySlice;
          bool contained_by_local_slice = false;
          if (allow_containment && !propagates_alias && !observes_locally &&
              statement.kind == mir::core::StatementKind::Assign &&
              statement.destination.kind == mir::core::PlaceKind::Local &&
              !statement.destination.projections.empty() &&
              statement.destination.projections.front().kind ==
                  mir::core::ProjectionKind::Index &&
              statement.value.kind == mir::core::RvalueKind::Use &&
              std::count_if(statement.value.operands.begin(), statement.value.operands.end(),
                            shell_operand) == 1U) {
            const mir::core::LocalDecl *container =
                source_.local(statement.destination.local);
            if (container != nullptr && container->type.shape == mir::core::TypeShape::Slice) {
              for (const mir::core::BasicBlock &candidate : source_.blocks) {
                if (candidate.id.value() <= allocation_block->id.value() ||
                    candidate.terminator.kind != mir::core::TerminatorKind::Runtime ||
                    candidate.terminator.runtime_op != mir::core::RuntimeOp::Allocate ||
                    candidate.terminator.destinations.size() != 1U)
                  continue;
                const mir::core::Place &candidate_destination =
                    candidate.terminator.destinations.front();
                if (candidate_destination.kind != mir::core::PlaceKind::Local ||
                    !candidate_destination.projections.empty() ||
                    candidate_destination.type.shape != mir::core::TypeShape::Slice)
                  continue;
                std::set<mir::core::LocalID> candidate_aliases{
                    candidate_destination.local};
                bool alias_changed = true;
                while (alias_changed) {
                  alias_changed = false;
                  for (const mir::core::BasicBlock &alias_block : source_.blocks) {
                    for (const mir::core::Statement &alias_statement : alias_block.statements) {
                      if (alias_statement.kind != mir::core::StatementKind::Assign ||
                          alias_statement.destination.kind != mir::core::PlaceKind::Local ||
                          !alias_statement.destination.projections.empty() ||
                          alias_statement.destination.type.shape != mir::core::TypeShape::Slice ||
                          (alias_statement.value.kind != mir::core::RvalueKind::Use &&
                           alias_statement.value.kind != mir::core::RvalueKind::Reslice) ||
                          alias_statement.value.operands.size() != 1U)
                        continue;
                      const mir::core::Operand &source =
                          alias_statement.value.operands.front();
                      if (source.kind == mir::core::OperandKind::Constant ||
                          source.place.kind != mir::core::PlaceKind::Local ||
                          !source.place.projections.empty() ||
                          candidate_aliases.find(source.place.local) == candidate_aliases.end())
                        continue;
                      alias_changed |=
                          candidate_aliases.insert(alias_statement.destination.local).second;
                    }
                  }
                }
                if (candidate_aliases.find(statement.destination.local) !=
                        candidate_aliases.end() &&
                    sliceAllocationCanUseStack(candidate.terminator, false) &&
                    sliceAllocationHasNoFollowingSafepoint(candidate.terminator)) {
                  contained_by_local_slice = true;
                  break;
                }
              }
            }
          }
          if (!propagates_alias && !observes_locally && !contained_by_local_slice)
            return false;
        }
        if (statement.kind == mir::core::StatementKind::Assign &&
            based_on_allocation(statement.destination) &&
            !statement.destination.projections.empty() &&
            statement.destination.projections.front().kind != mir::core::ProjectionKind::Index) {
          return false;
        }
      }

      const mir::core::Terminator &terminator = block.terminator;
      const bool shell_argument =
          std::any_of(terminator.arguments.begin(), terminator.arguments.end(), shell_operand);
      if (shell_argument) {
        const bool local_slice_runtime =
            terminator.kind == mir::core::TerminatorKind::Runtime &&
            (terminator.runtime_op == mir::core::RuntimeOp::SliceClear ||
             terminator.runtime_op == mir::core::RuntimeOp::SliceCopy);
        const bool contained_by_local_slice =
            allow_containment && terminator.kind == mir::core::TerminatorKind::Runtime &&
            terminator.runtime_op == mir::core::RuntimeOp::TypedCopy &&
            terminator.arguments.size() == 1U && shell_operand(terminator.arguments.front()) &&
            terminator.destinations.size() == 1U &&
            terminator.destinations.front().kind == mir::core::PlaceKind::Local &&
            !terminator.destinations.front().projections.empty() &&
            terminator.destinations.front().projections.front().kind ==
                mir::core::ProjectionKind::Index &&
            later_local_slice_contains(terminator.destinations.front().local);
        if (!local_slice_runtime && !contained_by_local_slice)
          return false;
      }
      if (terminator.kind == mir::core::TerminatorKind::SwitchInt &&
          shell_operand(terminator.condition)) {
        return false;
      }
      if (std::any_of(terminator.destinations.begin(), terminator.destinations.end(),
                      [&](const mir::core::Place &place) {
                        return based_on_allocation(place) && !place.projections.empty();
                      })) {
        return false;
      }
      for (const mir::core::SelectCase &select_case : terminator.select_cases) {
        if (shell_operand(select_case.channel) || shell_operand(select_case.send_value) ||
            shell_place(select_case.receive_value) || shell_place(select_case.receive_ok)) {
          return false;
        }
      }
    }
    return true;
  }

  bool mapAllocationCanUseStack(const mir::core::Terminator &allocation) const {
    if (allocation.kind != mir::core::TerminatorKind::Runtime ||
        (allocation.runtime_op != mir::core::RuntimeOp::MapMakeManaged &&
         allocation.runtime_op != mir::core::RuntimeOp::MapMakeManagedHint) ||
        allocation.destinations.size() != 1U ||
        allocation.destinations.front().kind != mir::core::PlaceKind::Local ||
        !allocation.destinations.front().projections.empty()) {
      return false;
    }
    const mir::core::LocalID allocation_local = allocation.destinations.front().local;
    const mir::core::BasicBlock *allocation_block = nullptr;
    for (const mir::core::BasicBlock &block : source_.blocks) {
      if (&block.terminator == &allocation) {
        allocation_block = &block;
        break;
      }
    }
    if (allocation_block == nullptr)
      return false;

    const auto reaches_allocation = [&](mir::core::BasicBlockID start) {
      std::vector<bool> visited(source_.blocks.size(), false);
      std::function<bool(mir::core::BasicBlockID)> visit =
          [&](mir::core::BasicBlockID current) -> bool {
        if (!current.isValid() || current.value() > source_.blocks.size())
          return false;
        if (current == allocation_block->id)
          return true;
        if (visited[current.value() - 1U])
          return false;
        visited[current.value() - 1U] = true;
        const mir::core::BasicBlock *block = source_.block(current);
        if (block == nullptr)
          return false;
        return std::any_of(block->terminator.edges.begin(), block->terminator.edges.end(),
                           [&](const mir::core::Edge &edge) { return visit(edge.target); });
      };
      return visit(start);
    };
    if (std::any_of(allocation_block->terminator.edges.begin(),
                    allocation_block->terminator.edges.end(),
                    [&](const mir::core::Edge &edge) { return reaches_allocation(edge.target); })) {
      return false;
    }

    std::set<mir::core::LocalID> aliases{allocation_local};
    const auto shell_place = [&](const mir::core::Place &place) {
      return place.kind == mir::core::PlaceKind::Local && place.projections.empty() &&
             aliases.find(place.local) != aliases.end();
    };
    const auto shell_operand = [&](const mir::core::Operand &operand) {
      return operand.kind != mir::core::OperandKind::Constant && shell_place(operand.place);
    };
    bool changed = true;
    while (changed) {
      changed = false;
      for (const mir::core::BasicBlock &block : source_.blocks) {
        for (const mir::core::Statement &statement : block.statements) {
          if (statement.kind != mir::core::StatementKind::Assign ||
              statement.destination.kind != mir::core::PlaceKind::Local ||
              !statement.destination.projections.empty() ||
              statement.destination.type.shape != mir::core::TypeShape::Map ||
              statement.value.kind != mir::core::RvalueKind::Use ||
              statement.value.operands.size() != 1U ||
              !shell_operand(statement.value.operands.front())) {
            continue;
          }
          changed |= aliases.insert(statement.destination.local).second;
        }
      }
    }
    for (mir::core::LocalID alias : aliases) {
      const mir::core::LocalDecl *local = source_.local(alias);
      if (local == nullptr || local->role == mir::core::LocalRole::Parameter ||
          local->role == mir::core::LocalRole::Return) {
        return false;
      }
    }

    for (const mir::core::BasicBlock &block : source_.blocks) {
      for (const mir::core::Statement &statement : block.statements) {
        if (statement.kind == mir::core::StatementKind::DebugPrint &&
            std::any_of(statement.arguments.begin(), statement.arguments.end(), shell_operand)) {
          return false;
        }
        if (statement.kind != mir::core::StatementKind::Assign &&
            statement.kind != mir::core::StatementKind::Evaluate) {
          continue;
        }
        if (statement.value.kind == mir::core::RvalueKind::AddressOf &&
            shell_place(statement.value.address_source)) {
          return false;
        }
        if (!std::any_of(statement.value.operands.begin(), statement.value.operands.end(),
                         shell_operand)) {
          continue;
        }
        const bool propagates_alias = statement.kind == mir::core::StatementKind::Assign &&
                                      statement.destination.kind == mir::core::PlaceKind::Local &&
                                      statement.destination.projections.empty() &&
                                      aliases.find(statement.destination.local) != aliases.end() &&
                                      statement.value.kind == mir::core::RvalueKind::Use &&
                                      statement.value.operands.size() == 1U;
        if (!propagates_alias)
          return false;
      }

      const mir::core::Terminator &terminator = block.terminator;
      if (terminator.kind == mir::core::TerminatorKind::SwitchInt &&
          shell_operand(terminator.condition)) {
        return false;
      }
      const bool uses_alias =
          std::any_of(terminator.arguments.begin(), terminator.arguments.end(), shell_operand);
      if (uses_alias) {
        const bool direct_operation =
            terminator.kind == mir::core::TerminatorKind::Runtime &&
            (terminator.runtime_op == mir::core::RuntimeOp::MapLookup ||
             terminator.runtime_op == mir::core::RuntimeOp::MapInsert ||
             terminator.runtime_op == mir::core::RuntimeOp::MapLength ||
             terminator.runtime_op == mir::core::RuntimeOp::MapDelete ||
             terminator.runtime_op == mir::core::RuntimeOp::MapClear ||
             terminator.runtime_op == mir::core::RuntimeOp::MapRangeNext) &&
            !terminator.arguments.empty() && shell_operand(terminator.arguments.front()) &&
            std::none_of(terminator.arguments.begin() + 1, terminator.arguments.end(),
                         shell_operand);
        bool contained_by_stack_map = false;
        if (!direct_operation && terminator.kind == mir::core::TerminatorKind::Runtime &&
            terminator.runtime_op == mir::core::RuntimeOp::MapInsert &&
            terminator.arguments.size() >= 3U && shell_operand(terminator.arguments.back()) &&
            std::count_if(terminator.arguments.begin(), terminator.arguments.end(),
                          shell_operand) == 1U) {
          const mir::core::Operand &container = terminator.arguments.front();
          if (container.kind != mir::core::OperandKind::Constant &&
              container.place.kind == mir::core::PlaceKind::Local &&
              container.place.projections.empty() &&
              container.place.type.shape == mir::core::TypeShape::Map) {
            const mir::core::Terminator *container_allocation = nullptr;
            const mir::core::BasicBlock *container_block = nullptr;
            for (const mir::core::BasicBlock &candidate : source_.blocks) {
              if (candidate.id.value() <= allocation_block->id.value() ||
                  candidate.terminator.kind != mir::core::TerminatorKind::Runtime ||
                  (candidate.terminator.runtime_op != mir::core::RuntimeOp::MapMakeManaged &&
                   candidate.terminator.runtime_op !=
                       mir::core::RuntimeOp::MapMakeManagedHint) ||
                  candidate.terminator.destinations.size() != 1U)
                continue;
              const mir::core::Place &candidate_destination =
                  candidate.terminator.destinations.front();
              if (candidate_destination.kind != mir::core::PlaceKind::Local ||
                  !candidate_destination.projections.empty())
                continue;
              std::set<mir::core::LocalID> candidate_aliases{candidate_destination.local};
              bool alias_changed = true;
              while (alias_changed) {
                alias_changed = false;
                for (const mir::core::BasicBlock &alias_block : source_.blocks) {
                  for (const mir::core::Statement &statement : alias_block.statements) {
                    if (statement.kind != mir::core::StatementKind::Assign ||
                        statement.destination.kind != mir::core::PlaceKind::Local ||
                        !statement.destination.projections.empty() ||
                        statement.destination.type.shape != mir::core::TypeShape::Map ||
                        statement.value.kind != mir::core::RvalueKind::Use ||
                        statement.value.operands.size() != 1U)
                      continue;
                    const mir::core::Operand &source = statement.value.operands.front();
                    if (source.kind == mir::core::OperandKind::Constant ||
                        source.place.kind != mir::core::PlaceKind::Local ||
                        !source.place.projections.empty() ||
                        candidate_aliases.find(source.place.local) == candidate_aliases.end())
                      continue;
                    alias_changed |=
                        candidate_aliases.insert(statement.destination.local).second;
                  }
                }
              }
              if (candidate_aliases.find(container.place.local) != candidate_aliases.end()) {
                container_allocation = &candidate.terminator;
                container_block = &candidate;
                break;
              }
            }
            // Requiring the owner allocation to appear later gives nested
            // stack maps construction order. Owners are selected first, so
            // containment also requires actual placement within the budget.
            // Function-exit cleanup runs in reverse construction order.
            contained_by_stack_map =
                container_allocation != nullptr && container_block != nullptr &&
                std::any_of(stack_map_placements_.begin(), stack_map_placements_.end(),
                            [&](const StackMapPlacement &placement) {
                              return placement.allocation == container_allocation;
                            });
          }
        }
        if (!direct_operation && !contained_by_stack_map)
          return false;
      }
      if (std::any_of(terminator.destinations.begin(), terminator.destinations.end(),
                      [&](const mir::core::Place &place) {
                        return shell_place(place) && &terminator != &allocation;
                      })) {
        return false;
      }
      for (const mir::core::SelectCase &select_case : terminator.select_cases) {
        if (shell_operand(select_case.channel) || shell_operand(select_case.send_value) ||
            shell_place(select_case.receive_value) || shell_place(select_case.receive_ok)) {
          return false;
        }
      }
    }
    return true;
  }

  llvm::Function *runtimeFunction(const mir::core::Terminator &terminator) {
    const RuntimeDeclaration &declaration = RuntimeRegistry::declaration(terminator.runtime_op);
    std::vector<llvm::Type *> parameters(declaration.parameter_count,
                                         llvm::PointerType::get(artifact_.context, 0));
    llvm::Type *result = declaration.returns_status
                             ? static_cast<llvm::Type *>(llvm::Type::getInt32Ty(artifact_.context))
                             : static_cast<llvm::Type *>(llvm::Type::getVoidTy(artifact_.context));
    llvm::FunctionCallee callee = artifact_.module->getOrInsertFunction(
        declaration.symbol, llvm::FunctionType::get(result, parameters, false));
    auto *function = llvm::cast<llvm::Function>(callee.getCallee());
    if (declaration.unwind == RuntimeUnwind::NoUnwind) {
      function->addFnAttr(llvm::Attribute::NoUnwind);
    }
    if (declaration.convergent) {
      function->addFnAttr(llvm::Attribute::Convergent);
    }
    ++artifact_.lowering_audit.runtime_declarations;
    if (terminator.runtime_op == mir::core::RuntimeOp::SafepointPoll) {
      ++artifact_.lowering_audit.safepoint_markers;
    }
    return function;
  }

  llvm::GlobalVariable *typeDescriptor(const mir::core::TypeRef &type,
                                       std::string_view type_identity) {
    llvm::Type *value_type = llvmType(artifact_.context, type);
    if (value_type == nullptr || value_type->isVoidTy() || !value_type->isSized())
      return nullptr;
    const bool pointer_value = type.shape == mir::core::TypeShape::Pointer ||
                               type.shape == mir::core::TypeShape::UnsafePointer;
    std::string suffix;
    if (type.shape == mir::core::TypeShape::Bool) {
      suffix = "bool";
    } else if (type.shape == mir::core::TypeShape::Int) {
      if (type.integer_bits == 0U)
        return nullptr;
      suffix = type.integer_signed && type.integer_bits == 64U
                   ? "int"
                   : (type.integer_signed ? "int" : "uint") + std::to_string(type.integer_bits);
    } else if ((pointer_value || type.shape == mir::core::TypeShape::Aggregate) &&
               !type_identity.empty()) {
      std::ostringstream encoded;
      encoded << (pointer_value ? "pointer." : "aggregate.") << std::hex << std::setw(16)
              << std::setfill('0') << stableTypeHash(type_identity);
      suffix = encoded.str();
    } else {
      std::ostringstream encoded;
      encoded << static_cast<unsigned>(type.shape) << "." << type.id.value();
      suffix = encoded.str();
    }
    const std::string symbol = "lions.type.v0." + suffix;
    if (llvm::GlobalVariable *existing = artifact_.module->getNamedGlobal(symbol)) {
      return existing;
    }
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i16 = llvm::Type::getInt16Ty(artifact_.context);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *descriptor_type = llvm::StructType::get(
        artifact_.context, {i32, i8, i8, i16, i32, i64, i64, pointer, i64, i64, pointer, pointer,
                            pointer, pointer, pointer, i32, i32, pointer, pointer});
    const std::string descriptor_name = type_identity.empty() ? suffix : std::string(type_identity);
    llvm::Constant *name =
        llvm::ConstantDataArray::getString(artifact_.context, descriptor_name, true);
    auto *name_global = new llvm::GlobalVariable(*artifact_.module, name->getType(), true,
                                                 llvm::GlobalValue::PrivateLinkage, name,
                                                 "lions.type.v0.name." + suffix);
    name_global->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
    name_global->setAlignment(llvm::Align(1));
    llvm::Constant *null_pointer =
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    const llvm::DataLayout &data_layout = artifact_.module->getDataLayout();
    const std::uint64_t scalar_size = data_layout.getTypeAllocSize(value_type).getFixedValue();
    const std::uint64_t pointer_size = data_layout.getPointerSize();
    std::vector<std::uint8_t> bitmap_bytes(
        static_cast<std::size_t>((scalar_size + pointer_size - 1U) / pointer_size), 0U);
    std::uint64_t pointer_bytes = 0;
    std::function<void(llvm::Type *, std::uint64_t)> mark_pointers = [&](llvm::Type *current,
                                                                         std::uint64_t offset) {
      if (current->isPointerTy()) {
        bitmap_bytes[static_cast<std::size_t>(offset / pointer_size)] = 1U;
        pointer_bytes = std::max(pointer_bytes, offset + pointer_size);
        return;
      }
      if (auto *structure = llvm::dyn_cast<llvm::StructType>(current)) {
        const llvm::StructLayout *layout = data_layout.getStructLayout(structure);
        for (std::size_t index = 0; index < structure->getNumElements(); ++index)
          mark_pointers(structure->getElementType(index), offset + layout->getElementOffset(index));
        return;
      }
      if (auto *array = llvm::dyn_cast<llvm::ArrayType>(current)) {
        const std::uint64_t stride =
            data_layout.getTypeAllocSize(array->getElementType()).getFixedValue();
        for (std::uint64_t index = 0; index < array->getNumElements(); ++index)
          mark_pointers(array->getElementType(), offset + index * stride);
      }
    };
    mark_pointers(value_type, 0U);
    llvm::Constant *pointer_bitmap = null_pointer;
    if (pointer_bytes != 0U) {
      llvm::Constant *bitmap = llvm::ConstantDataArray::get(artifact_.context, bitmap_bytes);
      auto *bitmap_global = new llvm::GlobalVariable(*artifact_.module, bitmap->getType(), true,
                                                     llvm::GlobalValue::PrivateLinkage, bitmap,
                                                     "lions.type.v0.bitmap." + suffix);
      bitmap_global->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
      bitmap_global->setAlignment(llvm::Align(1));
      pointer_bitmap = bitmap_global;
    }
    const std::uint64_t type_hash =
        type.shape == mir::core::TypeShape::Bool ? 0x4c494f4e53424f4fULL
        : type.shape == mir::core::TypeShape::Int
            ? (type.integer_signed && type.integer_bits == 64U ? 0x4c494f4e53494e54ULL
                                                               : stableTypeHash(suffix))
            : stableTypeHash(descriptor_name);
    const unsigned type_kind = type.shape == mir::core::TypeShape::Bool ? 1U
                               : type.shape == mir::core::TypeShape::Int
                                   ? (type.integer_signed ? 2U : 3U)
                               : type.shape == mir::core::TypeShape::Array         ? 5U
                               : type.shape == mir::core::TypeShape::Interface     ? 7U
                               : type.shape == mir::core::TypeShape::Map           ? 8U
                               : type.shape == mir::core::TypeShape::Pointer       ? 9U
                               : type.shape == mir::core::TypeShape::Slice         ? 10U
                               : type.shape == mir::core::TypeShape::String        ? 11U
                               : type.shape == mir::core::TypeShape::Aggregate     ? 12U
                               : type.shape == mir::core::TypeShape::UnsafePointer ? 13U
                                                                                   : 0U;
    if (type_kind == 0U || scalar_size == 0U ||
        data_layout.getABITypeAlign(value_type).value() > 255U)
      return nullptr;
    const auto callback = [&](std::string_view symbol, bool hash) -> llvm::Constant * {
      std::vector<llvm::Type *> parameters =
          hash ? std::vector<llvm::Type *>{pointer, pointer, i64, pointer}
               : std::vector<llvm::Type *>{pointer, pointer, pointer, pointer};
      llvm::FunctionCallee callee = artifact_.module->getOrInsertFunction(
          symbol, llvm::FunctionType::get(i32, parameters, false));
      auto *function = llvm::cast<llvm::Function>(callee.getCallee());
      function->addFnAttr(llvm::Attribute::NoUnwind);
      return function;
    };
    std::function<bool(const mir::core::TypeRef &, std::size_t)> comparable =
        [&](const mir::core::TypeRef &candidate, std::size_t depth) {
          if (depth > 64U)
            return false;
          switch (candidate.shape) {
          case mir::core::TypeShape::Bool:
          case mir::core::TypeShape::Int:
          case mir::core::TypeShape::String:
          case mir::core::TypeShape::Pointer:
          case mir::core::TypeShape::UnsafePointer:
          case mir::core::TypeShape::Interface:
            return true;
          case mir::core::TypeShape::Aggregate:
            return !candidate.field_types.empty() &&
                   std::all_of(candidate.field_types.begin(), candidate.field_types.end(),
                               [&](const mir::core::TypeRef &field) {
                                 return comparable(field, depth + 1U);
                               });
          default:
            return false;
          }
        };
    llvm::Constant *hash_callback = null_pointer;
    llvm::Constant *equal_callback = null_pointer;
    std::uint32_t flags = 0U;
    if (type.shape == mir::core::TypeShape::Bool || type.shape == mir::core::TypeShape::Int ||
        pointer_value) {
      flags = runtime::abi::TypeComparable | runtime::abi::TypeDirectInterface |
              runtime::abi::TypeRegularMemory;
    } else if (type.shape == mir::core::TypeShape::String) {
      flags = runtime::abi::TypeComparable;
      hash_callback = callback("lions.rt.v0.hash_string", true);
      equal_callback = callback("lions.rt.v0.equal_string", false);
    } else if (type.shape == mir::core::TypeShape::Interface) {
      flags = runtime::abi::TypeComparable;
      hash_callback = callback("lions.rt.v0.hash_interface", true);
      equal_callback = callback("lions.rt.v0.equal_interface", false);
    } else if (type.shape == mir::core::TypeShape::Aggregate && comparable(type, 0U)) {
      flags = runtime::abi::TypeComparable;
      hash_callback = callback("lions.rt.v0.hash_aggregate", true);
      equal_callback = callback("lions.rt.v0.equal_aggregate", false);
    }
    llvm::Constant *field_table = null_pointer;
    std::uint32_t field_count = 0U;
    if (type.shape == mir::core::TypeShape::Aggregate) {
      if (type.field_types.size() != type.field_shapes.size() || type.field_types.empty())
        return nullptr;
      auto *structure = llvm::dyn_cast<llvm::StructType>(value_type);
      if (structure == nullptr || structure->getNumElements() != type.field_types.size())
        return nullptr;
      llvm::StructType *field_descriptor_type =
          llvm::StructType::get(artifact_.context, {pointer, pointer, i64, i32, i32});
      const llvm::StructLayout *structure_layout = data_layout.getStructLayout(structure);
      std::vector<llvm::Constant *> fields;
      fields.reserve(type.field_types.size());
      for (std::size_t index = 0; index < type.field_types.size(); ++index) {
        const std::string field_identity = descriptor_name + ".field." + std::to_string(index);
        llvm::GlobalVariable *field_type = typeDescriptor(type.field_types[index], field_identity);
        if (field_type == nullptr)
          return nullptr;
        llvm::Constant *field_name_data = llvm::ConstantDataArray::getString(
            artifact_.context, "field" + std::to_string(index), true);
        auto *field_name = new llvm::GlobalVariable(
            *artifact_.module, field_name_data->getType(), true, llvm::GlobalValue::PrivateLinkage,
            field_name_data, "lions.type.v0.field.name." + suffix + "." + std::to_string(index));
        field_name->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
        field_name->setAlignment(llvm::Align(1));
        fields.push_back(llvm::ConstantStruct::get(
            field_descriptor_type,
            {field_name, field_type,
             llvm::ConstantInt::get(i64, structure_layout->getElementOffset(index)),
             llvm::ConstantInt::get(i32, 0), llvm::ConstantInt::get(i32, 0)}));
      }
      llvm::ArrayType *field_array_type =
          llvm::ArrayType::get(field_descriptor_type, fields.size());
      auto *field_global = new llvm::GlobalVariable(
          *artifact_.module, field_array_type, true, llvm::GlobalValue::PrivateLinkage,
          llvm::ConstantArray::get(field_array_type, fields), "lions.type.v0.fields." + suffix);
      field_global->setAlignment(llvm::Align(8));
      field_table = field_global;
      field_count = static_cast<std::uint32_t>(fields.size());
    }
    llvm::Constant *descriptor = llvm::ConstantStruct::get(
        descriptor_type,
        {llvm::ConstantInt::get(i32, 0), llvm::ConstantInt::get(i8, type_kind),
         llvm::ConstantInt::get(i8, data_layout.getABITypeAlign(value_type).value()),
         llvm::ConstantInt::get(i16, 0), llvm::ConstantInt::get(i32, flags),
         llvm::ConstantInt::get(i64, scalar_size), llvm::ConstantInt::get(i64, pointer_bytes),
         pointer_bitmap,
         llvm::ConstantInt::get(i64, pointer_bytes == 0U ? 0U : bitmap_bytes.size()),
         llvm::ConstantInt::get(i64, type_hash), name_global, null_pointer, hash_callback,
         equal_callback, null_pointer, llvm::ConstantInt::get(i32, 0),
         llvm::ConstantInt::get(i32, field_count), field_table, null_pointer});
    auto *result = new llvm::GlobalVariable(*artifact_.module, descriptor_type, true,
                                            llvm::GlobalValue::PrivateLinkage, descriptor, symbol);
    result->setAlignment(llvm::Align(8));
    return result;
  }

  void initializeOperationFrame(llvm::StructType *frame_type, llvm::AllocaInst *frame,
                                runtime::abi::RuntimeOperation operation) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::abi::helper_abi_version),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, static_cast<std::uint32_t>(operation)),
                         builder_.CreateStructGEP(header_type, header, 2));
  }

  struct CurrentExecutionCall final {
    llvm::AllocaInst *context = nullptr;
    llvm::CallInst *status = nullptr;
  };

  CurrentExecutionCall emitCurrentExecutionContext(std::string_view name) {
    const std::string prefix(name);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::AllocaInst *context =
        builder_.CreateAlloca(pointer, nullptr, prefix + ".current.context");
    llvm::AllocaInst *goroutine =
        builder_.CreateAlloca(i64, nullptr, prefix + ".current.goroutine");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         context);
    builder_.CreateStore(llvm::ConstantInt::get(i64, 0), goroutine);
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer, pointer, i32, i32});
    llvm::AllocaInst *frame =
        builder_.CreateAlloca(frame_type, nullptr, prefix + ".current.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::contextabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    builder_.CreateStore(llvm::ConstantInt::get(i32, sizeof(runtime::contextabi::CurrentFrameV1)),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(context, builder_.CreateStructGEP(frame_type, frame, 3));
    builder_.CreateStore(goroutine, builder_.CreateStructGEP(frame_type, frame, 4));
    llvm::FunctionCallee provider =
        artifact_.module->getOrInsertFunction(runtime::contextabi::currentProviderSymbolV1,
                                              llvm::FunctionType::get(i32, {pointer}, false));
    llvm::CallInst *status = builder_.CreateCall(provider, {frame}, prefix + ".current.status");
    ++artifact_.lowering_audit.runtime_declarations;
    return CurrentExecutionCall{context, status};
  }

  llvm::StructType *languageFrameHeaderType() {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    return llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer, i32, i32});
  }

  void initializeLanguageFrame(llvm::StructType *frame_type, llvm::AllocaInst *frame) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::StructType *header_type = languageFrameHeaderType();
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::frameabi::abiVersionV1),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(builder_.CreateLoad(pointer, language_frame_context_),
                         builder_.CreateStructGEP(header_type, header, 3));
  }

  llvm::CallInst *callLanguageFrameProvider(std::string_view symbol, llvm::AllocaInst *frame) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::FunctionCallee callee = artifact_.module->getOrInsertFunction(
        symbol, llvm::FunctionType::get(i32, {pointer}, false));
    auto *function = llvm::cast<llvm::Function>(callee.getCallee());
    function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    return builder_.CreateCall(callee, {frame});
  }

  llvm::CallInst *callDirectLanguageFrameProvider(std::string_view symbol, llvm::FunctionType *type,
                                                  llvm::ArrayRef<llvm::Value *> arguments) {
    llvm::FunctionCallee callee = artifact_.module->getOrInsertFunction(symbol, type);
    auto *function = llvm::cast<llvm::Function>(callee.getCallee());
    function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    return builder_.CreateCall(callee, arguments);
  }

  BackendStatus emitLanguageFrameStorageOnly() {
    llvm::BasicBlock *source_entry = blocks_[source_.entry.value() - 1U];
    llvm::BasicBlock *prologue = llvm::BasicBlock::Create(
        artifact_.context, "language.frame.lazy.entry", function_, source_entry);
    builder_.SetInsertPoint(prologue);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    language_frame_token_ = builder_.CreateAlloca(i64, nullptr, "language.frame.token");
    builder_.CreateStore(llvm::ConstantInt::get(i64, 0), language_frame_token_);
    language_frame_context_ = builder_.CreateAlloca(pointer, nullptr, "language.frame.context");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         language_frame_context_);
    builder_.CreateBr(source_entry);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus ensureLanguageFrameEntered() {
    if (!source_.language_frame_managed || language_frame_context_ == nullptr ||
        language_frame_token_ == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "lazy language frame has no context/token storage");
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *enter =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.lazy.enter", function);
    llvm::BasicBlock *ready =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.lazy.ready", function);
    builder_.CreateCondBr(
        builder_.CreateICmpEQ(
            builder_.CreateLoad(pointer, language_frame_context_),
            llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer))),
        enter, ready);
    builder_.SetInsertPoint(enter);
    llvm::FunctionType *enter_type = llvm::FunctionType::get(i32, {pointer, pointer}, false);
    llvm::CallInst *status =
        callDirectLanguageFrameProvider(runtime::frameabi::enterProviderSymbolV2, enter_type,
                                        {language_frame_context_, language_frame_token_});
    llvm::BasicBlock *failed =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.lazy.enter.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(status, llvm::ConstantInt::get(i32, 0)), ready,
                          failed);
    builder_.SetInsertPoint(failed);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus,
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), status);
    builder_.SetInsertPoint(ready);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus emitLanguageFrameEnter() {
    llvm::BasicBlock *source_entry = blocks_[source_.entry.value() - 1U];
    llvm::BasicBlock *prologue = llvm::BasicBlock::Create(artifact_.context, "language.frame.entry",
                                                          function_, source_entry);
    builder_.SetInsertPoint(prologue);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    language_frame_token_ = builder_.CreateAlloca(i64, nullptr, "language.frame.token");
    builder_.CreateStore(llvm::ConstantInt::get(i64, 0), language_frame_token_);
    language_frame_context_ = builder_.CreateAlloca(pointer, nullptr, "language.frame.context");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         language_frame_context_);
    llvm::FunctionType *enter_type = llvm::FunctionType::get(i32, {pointer, pointer}, false);
    llvm::CallInst *status =
        callDirectLanguageFrameProvider(runtime::frameabi::enterProviderSymbolV2, enter_type,
                                        {language_frame_context_, language_frame_token_});
    llvm::BasicBlock *entered =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.entered", function_);
    llvm::BasicBlock *enter_failure =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.enter.failure", function_);
    builder_.CreateCondBr(builder_.CreateICmpEQ(status, llvm::ConstantInt::get(i32, 0)), entered,
                          enter_failure);
    builder_.SetInsertPoint(enter_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), status);
    builder_.SetInsertPoint(entered);
    builder_.CreateBr(source_entry);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus emitLanguageFrameLeave() {
    if (!source_.language_frame_managed || language_frame_context_ == nullptr ||
        language_frame_token_ == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR, "managed language frame has no entry token");
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::FunctionType *leave_type = llvm::FunctionType::get(i32, {pointer, i64}, false);
    llvm::CallInst *status =
        callDirectLanguageFrameProvider(runtime::frameabi::leaveProviderSymbolV2, leave_type,
                                        {builder_.CreateLoad(pointer, language_frame_context_),
                                         builder_.CreateLoad(i64, language_frame_token_)});
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *ready =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.left", function);
    llvm::BasicBlock *failed =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.leave.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(status, llvm::ConstantInt::get(i32, 0)), ready,
                          failed);
    builder_.SetInsertPoint(failed);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), status);
    builder_.SetInsertPoint(ready);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus emitLazyLanguageFrameLeave() {
    if (!lazy_channel_language_frame_)
      return emitLanguageFrameLeave();
    if (language_frame_context_ == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "lazy language frame has no context storage at return");
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *leave =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.lazy.leave", function);
    llvm::BasicBlock *joined =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.lazy.left", function);
    builder_.CreateCondBr(
        builder_.CreateICmpEQ(
            builder_.CreateLoad(pointer, language_frame_context_),
            llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer))),
        joined, leave);
    builder_.SetInsertPoint(leave);
    if (auto left = emitLanguageFrameLeave(); !left)
      return left;
    builder_.CreateBr(joined);
    builder_.SetInsertPoint(joined);
    return BackendStatus::success(std::monostate{});
  }

  void emitZeroReturn() {
    if (result_type_->isVoidTy())
      builder_.CreateRetVoid();
    else
      builder_.CreateRet(llvm::Constant::getNullValue(result_type_));
  }

  BackendStatus emitRecoveryReturn() {
    if (source_.recovery_result_locals.empty()) {
      emitZeroReturn();
      return BackendStatus::success(std::monostate{});
    }
    if (source_.recovery_result_locals.size() != return_locals_.size())
      return failure(BackendErrorCode::UnsupportedMIR,
                     "recovery continuation result arity does not match function ABI");
    if (source_.recovery_result_locals.size() == 1U) {
      llvm::AllocaInst *storage = localPointer(source_.recovery_result_locals.front());
      if (storage == nullptr)
        return failure(BackendErrorCode::UnsupportedMIR,
                       "recovery continuation result has no local storage");
      builder_.CreateRet(
          builder_.CreateLoad(storage->getAllocatedType(), storage, "recovery.result"));
      return BackendStatus::success(std::monostate{});
    }
    llvm::Value *aggregate = llvm::UndefValue::get(result_type_);
    for (std::size_t index = 0; index < source_.recovery_result_locals.size(); ++index) {
      llvm::AllocaInst *storage = localPointer(source_.recovery_result_locals[index]);
      if (storage == nullptr)
        return failure(BackendErrorCode::UnsupportedMIR,
                       "multi-result recovery continuation has no local storage");
      aggregate = builder_.CreateInsertValue(
          aggregate,
          builder_.CreateLoad(storage->getAllocatedType(), storage,
                              "recovery.result." + std::to_string(index)),
          index);
    }
    builder_.CreateRet(aggregate);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus emitLanguageFrameCheckpoint(llvm::BasicBlock *normal) {
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::AllocaInst *disposition =
        builder_.CreateAlloca(i32, nullptr, "language.frame.disposition");
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0), disposition);
    llvm::FunctionType *checkpoint_type =
        llvm::FunctionType::get(i32, {pointer, i64, pointer}, false);
    llvm::CallInst *status = callDirectLanguageFrameProvider(
        runtime::frameabi::checkpointProviderSymbolV2, checkpoint_type,
        {builder_.CreateLoad(pointer, language_frame_context_),
         builder_.CreateLoad(i64, language_frame_token_), disposition});
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *ready =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.checkpoint.ready", function);
    llvm::BasicBlock *failed =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.checkpoint.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(status, llvm::ConstantInt::get(i32, 0)), ready,
                          failed);
    builder_.SetInsertPoint(failed);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), status);

    builder_.SetInsertPoint(ready);
    llvm::BasicBlock *unwind =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.unwind", function);
    llvm::BasicBlock *recovery =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.recovery", function);
    llvm::BasicBlock *invalid =
        llvm::BasicBlock::Create(artifact_.context, "language.frame.checkpoint.invalid", function);
    llvm::Value *value = builder_.CreateLoad(i32, disposition);
    llvm::SwitchInst *dispatch = builder_.CreateSwitch(value, invalid, 3);
    auto *disposition_type = llvm::cast<llvm::IntegerType>(i32);
    dispatch->addCase(llvm::ConstantInt::get(disposition_type, 0), normal);
    dispatch->addCase(llvm::ConstantInt::get(disposition_type, 1), unwind);
    dispatch->addCase(llvm::ConstantInt::get(disposition_type, 2), recovery);
    builder_.SetInsertPoint(invalid);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(
                    i32, static_cast<std::int32_t>(runtime::abi::Status::InvalidOperationFrame)));
    builder_.SetInsertPoint(unwind);
    if (auto left = emitLanguageFrameLeave(); !left)
      return left;
    emitZeroReturn();
    builder_.SetInsertPoint(recovery);
    if (auto left = emitLanguageFrameLeave(); !left)
      return left;
    if (auto returned = emitRecoveryReturn(); !returned)
      return returned;
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerRegisterDefer(const mir::core::Terminator &terminator) {
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (terminator.callee.empty() || !terminator.destinations.empty() || normal == nullptr ||
        panic == nullptr || terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "RegisterDefer MIR adapter has an invalid direct-call contract");
    }

    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *closure_type = llvm::StructType::get(artifact_.context, {pointer, pointer});
    std::vector<llvm::Type *> capture_types;
    capture_types.reserve(terminator.arguments.size());
    mir::core::TypeRef environment_ref;
    environment_ref.shape = mir::core::TypeShape::Aggregate;
    for (const mir::core::Operand &capture : terminator.arguments) {
      llvm::Type *capture_type = llvmType(artifact_.context, capture.type);
      llvm::Value *capture_storage =
          capture.kind == mir::core::OperandKind::Constant ? nullptr : placePointer(capture.place);
      if (capture_type == nullptr || capture_type->isVoidTy() || capture_storage == nullptr ||
          !capture.place.projections.empty()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "RegisterDefer requires supported addressable captures");
      }
      capture_types.push_back(capture_type);
      environment_ref.field_ids.push_back(capture.type.id);
      environment_ref.field_shapes.push_back(capture.type.shape);
      environment_ref.field_types.push_back(capture.type);
    }

    const std::string wrapper_name =
        mangleBody(source_.stable_name) + ".defer." + std::to_string(defer_index_++);
    llvm::FunctionType *wrapper_type =
        llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer}, false);
    llvm::Function *wrapper = llvm::Function::Create(
        wrapper_type, llvm::GlobalValue::InternalLinkage, wrapper_name, *artifact_.module);
    wrapper->addFnAttr(llvm::Attribute::NoUnwind);
    auto wrapper_argument = wrapper->arg_begin();
    wrapper_argument->setName("runtime");
    ++wrapper_argument;
    llvm::Argument *wrapper_environment = &*wrapper_argument;
    wrapper_environment->setName("environment");
    ++wrapper_argument;
    wrapper_argument->setName("invocation");
    ++wrapper_argument;
    wrapper_argument->setName("result");
    llvm::BasicBlock *wrapper_entry = llvm::BasicBlock::Create(artifact_.context, "entry", wrapper);
    llvm::IRBuilder<> wrapper_builder(wrapper_entry);

    llvm::StructType *environment_type = nullptr;
    llvm::AllocaInst *environment = nullptr;
    llvm::GlobalVariable *environment_descriptor = nullptr;
    std::vector<llvm::Value *> deferred_arguments;
    deferred_arguments.reserve(capture_types.size());
    if (!capture_types.empty()) {
      environment_type = llvm::StructType::get(artifact_.context, capture_types);
      environment = builder_.CreateAlloca(environment_type, nullptr, "defer.environment");
      for (std::size_t index = 0; index < terminator.arguments.size(); ++index) {
        llvm::Value *source = placePointer(terminator.arguments[index].place);
        builder_.CreateStore(builder_.CreateLoad(capture_types[index], source, "defer.capture"),
                             builder_.CreateStructGEP(environment_type, environment, index));
        deferred_arguments.push_back(wrapper_builder.CreateLoad(
            capture_types[index],
            wrapper_builder.CreateStructGEP(environment_type, wrapper_environment, index),
            "defer.argument"));
      }
      environment_descriptor = typeDescriptor(environment_ref, wrapper_name + ".environment");
      if (environment_descriptor == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "RegisterDefer could not describe its capture environment");
      }
    }
    llvm::FunctionCallee deferred_callee = artifact_.module->getOrInsertFunction(
        mangleBody(terminator.callee),
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), capture_types, false));
    llvm::GlobalVariable *invocation_slot = deferInvocationSlot();
    llvm::Value *previous_invocation =
        wrapper_builder.CreateLoad(pointer, invocation_slot, "defer.previous.invocation");
    wrapper_builder.CreateStore(wrapper->getArg(2), invocation_slot);
    wrapper_builder.CreateCall(deferred_callee, deferred_arguments);
    wrapper_builder.CreateStore(previous_invocation, invocation_slot);
    wrapper_builder.CreateRet(llvm::ConstantInt::get(i32, 0));

    llvm::Constant *null_pointer =
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    llvm::AllocaInst *closure = builder_.CreateAlloca(closure_type, nullptr, "defer.closure");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(closure_type), closure);
    llvm::StructType *operation_header =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *make_frame_type = llvm::StructType::get(
        artifact_.context, {operation_header, pointer, pointer, pointer, pointer});
    llvm::AllocaInst *make_frame =
        builder_.CreateAlloca(make_frame_type, nullptr, "defer.make.frame.v0");
    initializeOperationFrame(make_frame_type, make_frame,
                             runtime::abi::RuntimeOperation::MakeClosure);
    builder_.CreateStore(wrapper, builder_.CreateStructGEP(make_frame_type, make_frame, 1));
    builder_.CreateStore(environment_descriptor == nullptr
                             ? static_cast<llvm::Value *>(null_pointer)
                             : static_cast<llvm::Value *>(environment_descriptor),
                         builder_.CreateStructGEP(make_frame_type, make_frame, 2));
    builder_.CreateStore(environment == nullptr ? static_cast<llvm::Value *>(null_pointer)
                                                : static_cast<llvm::Value *>(environment),
                         builder_.CreateStructGEP(make_frame_type, make_frame, 3));
    builder_.CreateStore(closure, builder_.CreateStructGEP(make_frame_type, make_frame, 4));
    mir::core::Terminator make_operation;
    make_operation.runtime_op = mir::core::RuntimeOp::MakeClosure;
    llvm::CallInst *make_status =
        builder_.CreateCall(runtimeFunction(make_operation), {make_frame});
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *make_ready =
        llvm::BasicBlock::Create(artifact_.context, "defer.make.ready", function);
    llvm::BasicBlock *make_failure =
        llvm::BasicBlock::Create(artifact_.context, "defer.make.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(make_status, llvm::ConstantInt::get(i32, 0)),
                          make_ready, make_failure);
    builder_.SetInsertPoint(make_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), make_status);

    builder_.SetInsertPoint(make_ready);
    if (source_.language_frame_managed) {
      llvm::StructType *register_frame_type =
          llvm::StructType::get(artifact_.context, {languageFrameHeaderType(), i64, closure_type});
      llvm::AllocaInst *register_frame =
          builder_.CreateAlloca(register_frame_type, nullptr, "defer.register.frame.v1");
      initializeLanguageFrame(register_frame_type, register_frame);
      builder_.CreateStore(builder_.CreateLoad(i64, language_frame_token_),
                           builder_.CreateStructGEP(register_frame_type, register_frame, 1));
      builder_.CreateStore(builder_.CreateLoad(closure_type, closure),
                           builder_.CreateStructGEP(register_frame_type, register_frame, 2));
      llvm::CallInst *register_status = callLanguageFrameProvider(
          runtime::frameabi::registerDeferProviderSymbolV1, register_frame);
      llvm::BasicBlock *register_failure =
          llvm::BasicBlock::Create(artifact_.context, "defer.register.failure", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(register_status, llvm::ConstantInt::get(i32, 0)),
                            edgeTarget(*normal), register_failure);
      builder_.SetInsertPoint(register_failure);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0), register_status);
      return BackendStatus::success(std::monostate{});
    }
    CurrentExecutionCall current = emitCurrentExecutionContext("defer.register");
    llvm::BasicBlock *context_ready =
        llvm::BasicBlock::Create(artifact_.context, "defer.context.ready", function);
    llvm::BasicBlock *context_failure =
        llvm::BasicBlock::Create(artifact_.context, "defer.context.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(current.status, llvm::ConstantInt::get(i32, 0)),
                          context_ready, context_failure);
    builder_.SetInsertPoint(context_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), current.status);

    builder_.SetInsertPoint(context_ready);
    llvm::StructType *register_frame_type =
        llvm::StructType::get(artifact_.context, {operation_header, pointer, closure_type});
    llvm::AllocaInst *register_frame =
        builder_.CreateAlloca(register_frame_type, nullptr, "defer.register.frame.v0");
    initializeOperationFrame(register_frame_type, register_frame,
                             runtime::abi::RuntimeOperation::RegisterDefer);
    builder_.CreateStore(builder_.CreateLoad(pointer, current.context),
                         builder_.CreateStructGEP(register_frame_type, register_frame, 1));
    builder_.CreateStore(builder_.CreateLoad(closure_type, closure),
                         builder_.CreateStructGEP(register_frame_type, register_frame, 2));
    llvm::CallInst *register_status =
        builder_.CreateCall(runtimeFunction(terminator), {register_frame});
    llvm::BasicBlock *register_failure =
        llvm::BasicBlock::Create(artifact_.context, "defer.register.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(register_status, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), register_failure);
    builder_.SetInsertPoint(register_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), register_status);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerRunDefers(const mir::core::Terminator &terminator) {
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (!terminator.arguments.empty() || !terminator.destinations.empty() || normal == nullptr ||
        panic == nullptr || terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "RunDefers MIR adapter has an invalid contract");
    }
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    if (source_.language_frame_managed) {
      llvm::StructType *run_frame_type =
          llvm::StructType::get(artifact_.context, {languageFrameHeaderType(), i64});
      llvm::AllocaInst *run_frame =
          builder_.CreateAlloca(run_frame_type, nullptr, "defer.run.frame.v1");
      initializeLanguageFrame(run_frame_type, run_frame);
      builder_.CreateStore(builder_.CreateLoad(i64, language_frame_token_),
                           builder_.CreateStructGEP(run_frame_type, run_frame, 1));
      llvm::CallInst *run_status =
          callLanguageFrameProvider(runtime::frameabi::runDefersProviderSymbolV1, run_frame);
      llvm::BasicBlock *run_failure =
          llvm::BasicBlock::Create(artifact_.context, "defer.run.failure", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(run_status, llvm::ConstantInt::get(i32, 0)),
                            edgeTarget(*normal), run_failure);
      builder_.SetInsertPoint(run_failure);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0), run_status);
      return BackendStatus::success(std::monostate{});
    }
    CurrentExecutionCall current = emitCurrentExecutionContext("defer.run");
    llvm::BasicBlock *context_ready =
        llvm::BasicBlock::Create(artifact_.context, "defer.run.context.ready", function);
    llvm::BasicBlock *context_failure =
        llvm::BasicBlock::Create(artifact_.context, "defer.run.context.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(current.status, llvm::ConstantInt::get(i32, 0)),
                          context_ready, context_failure);
    builder_.SetInsertPoint(context_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), current.status);

    builder_.SetInsertPoint(context_ready);
    llvm::StructType *operation_header =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *run_frame_type =
        llvm::StructType::get(artifact_.context, {operation_header, pointer});
    llvm::AllocaInst *run_frame =
        builder_.CreateAlloca(run_frame_type, nullptr, "defer.run.frame.v0");
    initializeOperationFrame(run_frame_type, run_frame, runtime::abi::RuntimeOperation::RunDefers);
    builder_.CreateStore(builder_.CreateLoad(pointer, current.context),
                         builder_.CreateStructGEP(run_frame_type, run_frame, 1));
    llvm::CallInst *run_status = builder_.CreateCall(runtimeFunction(terminator), {run_frame});
    llvm::BasicBlock *run_failure =
        llvm::BasicBlock::Create(artifact_.context, "defer.run.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(run_status, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), run_failure);
    builder_.SetInsertPoint(run_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), run_status);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerRecover(const mir::core::Terminator &terminator) {
    if (!terminator.arguments.empty() || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 1U ||
        terminator.edges.front().kind != mir::core::EdgeKind::Normal) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Recover MIR adapter has an invalid contract");
    }
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *payload = placePointer(destination);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *interface_type = llvm::StructType::get(artifact_.context, {pointer, pointer});
    if (payload == nullptr || destination.type.shape != mir::core::TypeShape::Interface ||
        !destination.projections.empty() ||
        llvmType(artifact_.context, destination.type) != interface_type) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Recover requires an exact addressable EmptyInterface result");
    }
    builder_.CreateStore(llvm::ConstantAggregateZero::get(interface_type), payload);
    llvm::GlobalVariable *invocation_slot = deferInvocationSlot();
    llvm::Value *invocation = builder_.CreateLoad(pointer, invocation_slot, "recover.invocation");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *invoke =
        llvm::BasicBlock::Create(artifact_.context, "recover.direct", function);
    builder_.CreateCondBr(
        builder_.CreateICmpEQ(
            invocation, llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer))),
        edgeTarget(terminator.edges.front()), invoke);

    builder_.SetInsertPoint(invoke);
    llvm::StructType *operation_header =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {operation_header, pointer, pointer, i64});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "recover.frame.v0");
    initializeOperationFrame(frame_type, frame, runtime::abi::RuntimeOperation::Recover);
    builder_.CreateStore(invocation, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(payload, builder_.CreateStructGEP(frame_type, frame, 2));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    if (!call->getType()->isVoidTy()) {
      return failure(BackendErrorCode::InvalidABI,
                     "Recover provider must preserve the frozen void ABI");
    }
    builder_.CreateBr(edgeTarget(terminator.edges.front()));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerInterfaceBox(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "InterfaceBox MIR adapter has an invalid arity");
    }
    const mir::core::Operand &argument = terminator.arguments.front();
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *source = argument.place.kind == mir::core::PlaceKind::Local
                              ? static_cast<llvm::Value *>(localPointer(argument.place.local))
                          : argument.place.kind == mir::core::PlaceKind::Global
                              ? static_cast<llvm::Value *>(globalPointer(argument.place.global))
                              : nullptr;
    llvm::Value *result = destination.kind == mir::core::PlaceKind::Global
                              ? static_cast<llvm::Value *>(globalPointer(destination.global))
                          : destination.kind == mir::core::PlaceKind::Local
                              ? static_cast<llvm::Value *>(localPointer(destination.local))
                              : nullptr;
    llvm::GlobalVariable *descriptor =
        typeDescriptor(argument.type, terminator.runtime_type_identity);
    if (argument.kind == mir::core::OperandKind::Constant || !argument.place.projections.empty() ||
        source == nullptr || result == nullptr || descriptor == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "InterfaceBox requires a supported addressable input and interface output");
    }
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *source_type = llvmType(artifact_.context, argument.type);
    const bool direct_shape = argument.type.shape == mir::core::TypeShape::Bool ||
                              argument.type.shape == mir::core::TypeShape::Int ||
                              argument.type.shape == mir::core::TypeShape::Pointer ||
                              argument.type.shape == mir::core::TypeShape::UnsafePointer;
    if (direct_shape && destination.type.shape == mir::core::TypeShape::Interface &&
        source_type != nullptr && source_type->isSized() &&
        artifact_.module->getDataLayout().getTypeAllocSize(source_type).getFixedValue() <=
            artifact_.module->getDataLayout().getPointerSize()) {
      const mir::core::Edge *normal = nullptr;
      for (const mir::core::Edge &edge : terminator.edges) {
        if (edge.kind == mir::core::EdgeKind::Normal)
          normal = &edge;
      }
      if (normal == nullptr)
        return failure(BackendErrorCode::UnsupportedMIR,
                       "direct InterfaceBox requires a normal successor");
      llvm::StructType *interface_type =
          llvm::StructType::get(artifact_.context, {pointer, pointer});
      builder_.CreateStore(descriptor, builder_.CreateStructGEP(interface_type, result, 0));
      llvm::Value *payload = builder_.CreateLoad(source_type, source, "interface.direct.value");
      if (payload->getType()->isIntegerTy()) {
        llvm::Type *word = llvm::IntegerType::get(
            artifact_.context, artifact_.module->getDataLayout().getPointerSizeInBits());
        payload = builder_.CreateZExtOrTrunc(payload, word, "interface.direct.bits");
        payload = builder_.CreateIntToPtr(payload, pointer, "interface.direct.data");
      }
      if (!payload->getType()->isPointerTy())
        return failure(BackendErrorCode::UnsupportedMIR,
                       "direct InterfaceBox payload is not pointer-sized");
      builder_.CreateStore(payload, builder_.CreateStructGEP(interface_type, result, 1));
      builder_.CreateBr(edgeTarget(*normal));
      return BackendStatus::success(std::monostate{});
    }
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {header_type, pointer, pointer, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "interface.box.frame");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 5),
                         builder_.CreateStructGEP(header_type, header, 2));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(source, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(result, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
      else if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
    }
    if (normal == nullptr || panic == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "InterfaceBox requires normal and panic successors");
    }
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), edgeTarget(*panic));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerPanic(const mir::core::Terminator &terminator) {
    if (terminator.arguments.empty()) {
      llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0), llvm::ConstantInt::get(i32, 12));
      return BackendStatus::success(std::monostate{});
    }
    if (terminator.arguments.size() != 1U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "production panic requires one checked payload operand");
    }
    const mir::core::Operand &argument = terminator.arguments.front();
    llvm::Value *source =
        argument.kind == mir::core::OperandKind::Constant ? nullptr : placePointer(argument.place);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *interface_type = llvm::StructType::get(artifact_.context, {pointer, pointer});
    llvm::AllocaInst *payload =
        builder_.CreateAlloca(interface_type, nullptr, "panic.payload.interface");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(interface_type), payload);
    if (source == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "production panic payload must be materialized in addressable storage");
    }

    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *payload_ready =
        llvm::BasicBlock::Create(artifact_.context, "panic.payload.ready", function);
    if (argument.type.shape == mir::core::TypeShape::Interface) {
      llvm::Type *source_type = llvmType(artifact_.context, argument.type);
      if (source_type != interface_type) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "panic interface payload does not match EmptyInterface layout");
      }
      builder_.CreateStore(builder_.CreateLoad(source_type, source, "panic.interface"), payload);
      builder_.CreateBr(payload_ready);
    } else {
      llvm::GlobalVariable *descriptor =
          typeDescriptor(argument.type, terminator.runtime_type_identity);
      if (descriptor == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "panic payload has no descriptor-aware interface boxing path");
      }
      llvm::StructType *header_type =
          llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
      llvm::StructType *box_frame_type =
          llvm::StructType::get(artifact_.context, {header_type, pointer, pointer, pointer});
      llvm::AllocaInst *box_frame =
          builder_.CreateAlloca(box_frame_type, nullptr, "panic.interface.box.frame");
      builder_.CreateStore(llvm::ConstantAggregateZero::get(box_frame_type), box_frame);
      llvm::Value *header = builder_.CreateStructGEP(box_frame_type, box_frame, 0);
      builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                           builder_.CreateStructGEP(header_type, header, 0));
      const std::uint64_t box_frame_size =
          artifact_.module->getDataLayout().getTypeAllocSize(box_frame_type).getFixedValue();
      builder_.CreateStore(llvm::ConstantInt::get(i32, box_frame_size),
                           builder_.CreateStructGEP(header_type, header, 1));
      builder_.CreateStore(llvm::ConstantInt::get(i32, 5),
                           builder_.CreateStructGEP(header_type, header, 2));
      builder_.CreateStore(descriptor, builder_.CreateStructGEP(box_frame_type, box_frame, 1));
      builder_.CreateStore(source, builder_.CreateStructGEP(box_frame_type, box_frame, 2));
      builder_.CreateStore(payload, builder_.CreateStructGEP(box_frame_type, box_frame, 3));
      mir::core::Terminator box_operation;
      box_operation.runtime_op = mir::core::RuntimeOp::InterfaceBox;
      llvm::CallInst *box_status = builder_.CreateCall(runtimeFunction(box_operation), {box_frame});
      llvm::BasicBlock *box_failure =
          llvm::BasicBlock::Create(artifact_.context, "panic.payload.failure", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(box_status, llvm::ConstantInt::get(i32, 0)),
                            payload_ready, box_failure);
      builder_.SetInsertPoint(box_failure);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0), box_status);
    }

    builder_.SetInsertPoint(payload_ready);
    if (source_.language_frame_managed) {
      llvm::AllocaInst *recovery_owner =
          builder_.CreateAlloca(i64, nullptr, "panic.recovery.owner");
      builder_.CreateStore(llvm::ConstantInt::get(i64, 0), recovery_owner);
      llvm::StructType *panic_frame_type = llvm::StructType::get(
          artifact_.context, {languageFrameHeaderType(), i64, interface_type, pointer});
      llvm::AllocaInst *panic_frame =
          builder_.CreateAlloca(panic_frame_type, nullptr, "panic.begin.frame.v1");
      initializeLanguageFrame(panic_frame_type, panic_frame);
      builder_.CreateStore(builder_.CreateLoad(i64, language_frame_token_),
                           builder_.CreateStructGEP(panic_frame_type, panic_frame, 1));
      builder_.CreateStore(builder_.CreateLoad(interface_type, payload, "panic.payload"),
                           builder_.CreateStructGEP(panic_frame_type, panic_frame, 2));
      builder_.CreateStore(recovery_owner,
                           builder_.CreateStructGEP(panic_frame_type, panic_frame, 3));
      llvm::CallInst *panic_status =
          callLanguageFrameProvider(runtime::frameabi::beginPanicProviderSymbolV1, panic_frame);
      llvm::BasicBlock *recovered =
          llvm::BasicBlock::Create(artifact_.context, "panic.recovered", function);
      llvm::BasicBlock *unrecovered =
          llvm::BasicBlock::Create(artifact_.context, "panic.unrecovered", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(panic_status, llvm::ConstantInt::get(i32, 0)),
                            recovered, unrecovered);
      builder_.SetInsertPoint(unrecovered);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0), panic_status);
      builder_.SetInsertPoint(recovered);
      llvm::BasicBlock *owner_ready =
          llvm::BasicBlock::Create(artifact_.context, "panic.recovery.owner.ready", function);
      llvm::BasicBlock *owner_invalid =
          llvm::BasicBlock::Create(artifact_.context, "panic.recovery.owner.invalid", function);
      builder_.CreateCondBr(builder_.CreateICmpNE(builder_.CreateLoad(i64, recovery_owner),
                                                  llvm::ConstantInt::get(i64, 0)),
                            owner_ready, owner_invalid);
      builder_.SetInsertPoint(owner_invalid);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(i64, 0),
                  llvm::ConstantInt::get(
                      i32, static_cast<std::int32_t>(runtime::abi::Status::InvalidOperationFrame)));
      builder_.SetInsertPoint(owner_ready);
      llvm::BasicBlock *current_owner =
          llvm::BasicBlock::Create(artifact_.context, "panic.recovery.current.owner", function);
      llvm::BasicBlock *outer_owner =
          llvm::BasicBlock::Create(artifact_.context, "panic.recovery.outer.owner", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(builder_.CreateLoad(i64, recovery_owner),
                                                  builder_.CreateLoad(i64, language_frame_token_)),
                            current_owner, outer_owner);
      builder_.SetInsertPoint(outer_owner);
      if (auto left = emitLanguageFrameLeave(); !left)
        return left;
      emitZeroReturn();
      builder_.SetInsertPoint(current_owner);
      if (auto left = emitLanguageFrameLeave(); !left)
        return left;
      if (auto returned = emitRecoveryReturn(); !returned)
        return returned;
      return BackendStatus::success(std::monostate{});
    }
    llvm::AllocaInst *context = builder_.CreateAlloca(pointer, nullptr, "panic.current.context");
    llvm::AllocaInst *goroutine = builder_.CreateAlloca(i64, nullptr, "panic.current.goroutine");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         context);
    builder_.CreateStore(llvm::ConstantInt::get(i64, 0), goroutine);
    llvm::StructType *current_frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer, pointer, i32, i32});
    llvm::AllocaInst *current_frame =
        builder_.CreateAlloca(current_frame_type, nullptr, "panic.current.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(current_frame_type), current_frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::contextabi::abiVersionV1),
                         builder_.CreateStructGEP(current_frame_type, current_frame, 0));
    builder_.CreateStore(llvm::ConstantInt::get(i32, sizeof(runtime::contextabi::CurrentFrameV1)),
                         builder_.CreateStructGEP(current_frame_type, current_frame, 1));
    builder_.CreateStore(context, builder_.CreateStructGEP(current_frame_type, current_frame, 3));
    builder_.CreateStore(goroutine, builder_.CreateStructGEP(current_frame_type, current_frame, 4));
    llvm::FunctionCallee current_provider =
        artifact_.module->getOrInsertFunction(runtime::contextabi::currentProviderSymbolV1,
                                              llvm::FunctionType::get(i32, {pointer}, false));
    llvm::CallInst *current_status = builder_.CreateCall(current_provider, {current_frame});
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::BasicBlock *context_ready =
        llvm::BasicBlock::Create(artifact_.context, "panic.context.ready", function);
    llvm::BasicBlock *context_failure =
        llvm::BasicBlock::Create(artifact_.context, "panic.context.failure", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(current_status, llvm::ConstantInt::get(i32, 0)),
                          context_ready, context_failure);
    builder_.SetInsertPoint(context_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), current_status);

    builder_.SetInsertPoint(context_ready);
    llvm::StructType *operation_header =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *panic_frame_type =
        llvm::StructType::get(artifact_.context, {operation_header, pointer, interface_type});
    llvm::AllocaInst *panic_frame =
        builder_.CreateAlloca(panic_frame_type, nullptr, "panic.begin.frame.v0");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(panic_frame_type), panic_frame);
    llvm::Value *panic_header = builder_.CreateStructGEP(panic_frame_type, panic_frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(operation_header, panic_header, 0));
    const std::uint64_t panic_frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(panic_frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, panic_frame_size),
                         builder_.CreateStructGEP(operation_header, panic_header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 11),
                         builder_.CreateStructGEP(operation_header, panic_header, 2));
    builder_.CreateStore(builder_.CreateLoad(pointer, context, "panic.context"),
                         builder_.CreateStructGEP(panic_frame_type, panic_frame, 1));
    builder_.CreateStore(builder_.CreateLoad(interface_type, payload, "panic.payload"),
                         builder_.CreateStructGEP(panic_frame_type, panic_frame, 2));
    mir::core::Terminator begin_operation;
    begin_operation.runtime_op = mir::core::RuntimeOp::BeginPanic;
    llvm::CallInst *panic_status =
        builder_.CreateCall(runtimeFunction(begin_operation), {panic_frame});
    llvm::BasicBlock *recovered =
        llvm::BasicBlock::Create(artifact_.context, "panic.recovered", function);
    llvm::BasicBlock *unrecovered =
        llvm::BasicBlock::Create(artifact_.context, "panic.unrecovered", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(panic_status, llvm::ConstantInt::get(i32, 0)),
                          recovered, unrecovered);
    builder_.SetInsertPoint(unrecovered);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i64, 0), panic_status);
    builder_.SetInsertPoint(recovered);
    if (result_type_->isVoidTy())
      builder_.CreateRetVoid();
    else
      builder_.CreateRet(llvm::Constant::getNullValue(result_type_));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerAllocateObject(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate object MIR adapter has an invalid arity");
    }
    const mir::core::Operand &count_argument = terminator.arguments.front();
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *count = operand(count_argument);
    llvm::Value *destination_storage =
        destination.kind == mir::core::PlaceKind::Local && destination.projections.empty()
            ? static_cast<llvm::Value *>(localPointer(destination.local))
            : nullptr;
    const mir::core::TypeRef *element = destination.type.shape == mir::core::TypeShape::Pointer &&
                                                destination.type.element_types.size() == 1U
                                            ? &destination.type.element_types.front()
                                            : nullptr;
    llvm::GlobalVariable *descriptor = element == nullptr ? nullptr : typeDescriptor(*element, {});
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (count == nullptr || !count->getType()->isIntegerTy() || destination_storage == nullptr ||
        descriptor == nullptr || !destination_storage->getType()->isPointerTy()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate object requires an exact element descriptor and pointer output");
    }
    if (count->getType() != i64)
      count = builder_.CreateIntCast(count, i64, count_argument.type.integer_signed,
                                     "allocate.object.count");
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {header_type, pointer, i64, pointer});
    llvm::AllocaInst *result_storage =
        builder_.CreateAlloca(pointer, nullptr, "allocate.object.result");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         result_storage);
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "allocate.object.frame");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 2));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(count, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(result_storage, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate object requires normal and panic successors");
    }
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *success =
        llvm::BasicBlock::Create(artifact_.context, "allocate.object.success", function);
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "allocate.object.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)), success,
                          runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, count, llvm::ConstantInt::get(i64, 0), call);
    builder_.SetInsertPoint(success);
    builder_.CreateStore(builder_.CreateLoad(pointer, result_storage, "allocate.object.pointer"),
                         destination_storage);
    builder_.CreateBr(edgeTarget(*normal));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerAllocateSlice(const mir::core::Terminator &terminator) {
    if ((terminator.arguments.size() != 1U && terminator.arguments.size() != 2U) ||
        terminator.destinations.size() != 1U || terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate scalar-slice MIR adapter has an invalid arity");
    }
    const mir::core::Operand &length_argument = terminator.arguments.front();
    const mir::core::Operand &capacity_argument =
        terminator.arguments.size() == 2U ? terminator.arguments[1] : terminator.arguments.front();
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *length = operand(length_argument);
    llvm::Value *capacity = operand(capacity_argument);
    llvm::Value *destination_storage =
        destination.kind == mir::core::PlaceKind::Local && destination.projections.empty()
            ? static_cast<llvm::Value *>(localPointer(destination.local))
            : nullptr;
    mir::core::TypeRef element_type{destination.type.element_id, destination.type.element_shape};
    element_type.integer_bits = destination.type.element_integer_bits;
    element_type.integer_signed = destination.type.element_integer_signed;
    if (!destination.type.element_types.empty())
      element_type = destination.type.element_types.front();
    llvm::GlobalVariable *descriptor = typeDescriptor(element_type, {});
    llvm::Type *slice_type = llvmType(artifact_.context, destination.type);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (length == nullptr || !length->getType()->isIntegerTy() || capacity == nullptr ||
        !capacity->getType()->isIntegerTy() || destination_storage == nullptr ||
        descriptor == nullptr || slice_type == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate requires an integer count and a supported scalar-slice output");
    }
    if (length->getType() != i64)
      length = builder_.CreateIntCast(length, i64, length_argument.type.integer_signed,
                                      "allocate.native.length");
    if (capacity->getType() != i64)
      capacity = builder_.CreateIntCast(capacity, i64, capacity_argument.type.integer_signed,
                                        "allocate.native.capacity");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *negative_length =
        llvm::BasicBlock::Create(artifact_.context, "allocate.negative.length", function);
    llvm::BasicBlock *negative_capacity =
        llvm::BasicBlock::Create(artifact_.context, "allocate.negative.capacity", function);
    llvm::BasicBlock *invalid_bounds =
        llvm::BasicBlock::Create(artifact_.context, "allocate.invalid.bounds", function);
    llvm::BasicBlock *capacity_check =
        llvm::BasicBlock::Create(artifact_.context, "allocate.capacity.check", function);
    llvm::BasicBlock *bounds_check =
        llvm::BasicBlock::Create(artifact_.context, "allocate.bounds.check", function);
    llvm::BasicBlock *invoke_allocate =
        llvm::BasicBlock::Create(artifact_.context, "allocate.invoke", function);
    builder_.CreateCondBr(builder_.CreateICmpSLT(length, llvm::ConstantInt::getSigned(i64, 0),
                                                 "allocate.length.negative"),
                          negative_length, capacity_check);
    builder_.SetInsertPoint(negative_length);
    emitGoPanic(panicabi::ReasonV1::MakeSliceLength, length, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i32, panicabi::statusBounds));
    builder_.SetInsertPoint(capacity_check);
    builder_.CreateCondBr(builder_.CreateICmpSLT(capacity, llvm::ConstantInt::getSigned(i64, 0),
                                                 "allocate.capacity.negative"),
                          negative_capacity, bounds_check);
    builder_.SetInsertPoint(negative_capacity);
    emitGoPanic(panicabi::ReasonV1::MakeSliceLength, capacity, llvm::ConstantInt::get(i64, 0),
                llvm::ConstantInt::get(i32, panicabi::statusBounds));
    builder_.SetInsertPoint(bounds_check);
    builder_.CreateCondBr(
        builder_.CreateICmpUGT(length, capacity, "allocate.length.above.capacity"), invalid_bounds,
        invoke_allocate);
    builder_.SetInsertPoint(invalid_bounds);
    emitGoPanic(panicabi::ReasonV1::SliceHigh, length, capacity,
                llvm::ConstantInt::get(i32, panicabi::statusBounds));
    builder_.SetInsertPoint(invoke_allocate);
    if (knownPointerFree(element_type)) {
      llvm::Type *native_element = llvmType(artifact_.context, element_type);
      if (native_element == nullptr || !native_element->isSized()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "pointer-free slice allocation requires a fixed element layout");
      }
      const llvm::DataLayout &layout = artifact_.module->getDataLayout();
      const std::uint64_t element_size = layout.getTypeAllocSize(native_element).getFixedValue();
      const std::uint64_t element_alignment = layout.getABITypeAlign(native_element).value();
      llvm::AllocaInst *result_storage =
          builder_.CreateAlloca(pointer, nullptr, "allocate.pointer-free.result");
      builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                           result_storage);
      constexpr std::uint64_t maximum_stack_backing_bytes = 4096U;
      constexpr std::uint64_t maximum_function_slice_stack_bytes = 16U * 1024U;
      const bool bounded_stack_candidate =
          sliceAllocationCanUseStack(terminator) &&
          reserved_slice_stack_bytes_ <=
              maximum_function_slice_stack_bytes - maximum_stack_backing_bytes;
      llvm::BasicBlock *stack_allocate = nullptr;
      llvm::BasicBlock *runtime_allocate = nullptr;
      llvm::BasicBlock *allocation_ready = nullptr;
      llvm::Value *stack_storage = nullptr;
      if (bounded_stack_candidate) {
        reserved_slice_stack_bytes_ += maximum_stack_backing_bytes;
        stack_allocate =
            llvm::BasicBlock::Create(artifact_.context, "allocate.pointer-free.stack", function);
        runtime_allocate =
            llvm::BasicBlock::Create(artifact_.context, "allocate.pointer-free.heap", function);
        allocation_ready =
            llvm::BasicBlock::Create(artifact_.context, "allocate.pointer-free.ready", function);
        const std::uint64_t maximum_elements = maximum_stack_backing_bytes / element_size;
        builder_.CreateCondBr(builder_.CreateICmpULE(capacity,
                                                     llvm::ConstantInt::get(i64, maximum_elements),
                                                     "allocate.pointer-free.stack.bounded"),
                              stack_allocate, runtime_allocate);
        builder_.SetInsertPoint(stack_allocate);
        auto *backing =
            builder_.CreateAlloca(native_element, capacity, "allocate.pointer-free.stack.data");
        backing->setAlignment(llvm::Align(element_alignment));
        llvm::Value *bytes =
            element_size == 1U
                ? capacity
                : builder_.CreateMul(capacity, llvm::ConstantInt::get(i64, element_size),
                                     "allocate.pointer-free.stack.bytes", false, false);
        builder_.CreateMemSet(backing,
                              llvm::ConstantInt::get(llvm::Type::getInt8Ty(artifact_.context), 0),
                              bytes, llvm::MaybeAlign(element_alignment));
        stack_storage = backing;
        builder_.CreateBr(allocation_ready);
        builder_.SetInsertPoint(runtime_allocate);
      }
      llvm::FunctionCallee declaration = artifact_.module->getOrInsertFunction(
          runtime::sliceabi::makePointerFreeProviderSymbolV2,
          llvm::FunctionType::get(i32, {pointer, i64, i64, i64, pointer}, false));
      auto *provider = llvm::cast<llvm::Function>(declaration.getCallee());
      provider->addFnAttr(llvm::Attribute::NoUnwind);
      llvm::CallInst *call = builder_.CreateCall(
          provider, {llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                     llvm::ConstantInt::get(i64, element_size),
                     llvm::ConstantInt::get(i64, element_alignment), capacity, result_storage});
      ++artifact_.lowering_audit.runtime_declarations;
      const mir::core::Edge *normal = nullptr;
      const mir::core::Edge *panic = nullptr;
      for (const mir::core::Edge &edge : terminator.edges) {
        if (edge.kind == mir::core::EdgeKind::Normal)
          normal = &edge;
        else if (edge.kind == mir::core::EdgeKind::Panic)
          panic = &edge;
      }
      if (normal == nullptr || panic == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "Allocate scalar-slice requires normal and panic successors");
      }
      llvm::BasicBlock *success =
          llvm::BasicBlock::Create(artifact_.context, "allocate.pointer-free.success", function);
      llvm::BasicBlock *runtime_failure =
          llvm::BasicBlock::Create(artifact_.context, "allocate.pointer-free.status", function);
      builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)), success,
                            runtime_failure);
      builder_.SetInsertPoint(runtime_failure);
      emitGoPanic(panicabi::ReasonV1::RuntimeStatus, capacity, llvm::ConstantInt::get(i64, 0),
                  call);
      builder_.SetInsertPoint(success);
      llvm::Value *allocated =
          builder_.CreateLoad(pointer, result_storage, "allocate.pointer-free.data");
      if (bounded_stack_candidate) {
        builder_.CreateBr(allocation_ready);
        builder_.SetInsertPoint(allocation_ready);
        auto *selected = builder_.CreatePHI(pointer, 2, "allocate.pointer-free.selected");
        selected->addIncoming(stack_storage, stack_allocate);
        selected->addIncoming(allocated, success);
        allocated = selected;
      }
      llvm::Value *slice = llvm::UndefValue::get(slice_type);
      slice = builder_.CreateInsertValue(slice, allocated, 0, "allocate.pointer-free.slice.data");
      slice = builder_.CreateInsertValue(slice, length, 1, "allocate.pointer-free.slice.length");
      slice =
          builder_.CreateInsertValue(slice, capacity, 2, "allocate.pointer-free.slice.capacity");
      builder_.CreateStore(slice, destination_storage);
      builder_.CreateBr(edgeTarget(*normal));
      return BackendStatus::success(std::monostate{});
    }
    llvm::Type *native_element = llvmType(artifact_.context, element_type);
    if (native_element == nullptr || !native_element->isSized()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "pointer-bearing slice allocation requires a fixed element layout");
    }
    const llvm::DataLayout &layout = artifact_.module->getDataLayout();
    const std::uint64_t element_size = layout.getTypeAllocSize(native_element).getFixedValue();
    const std::uint64_t element_alignment = layout.getABITypeAlign(native_element).value();
    constexpr std::uint64_t maximum_stack_backing_bytes = 4096U;
    constexpr std::uint64_t maximum_function_slice_stack_bytes = 16U * 1024U;
    const bool bounded_stack_candidate =
        element_size != 0 && sliceAllocationCanUseStack(terminator) &&
        sliceAllocationHasNoFollowingSafepoint(terminator) &&
        reserved_slice_stack_bytes_ <=
            maximum_function_slice_stack_bytes - maximum_stack_backing_bytes;
    llvm::BasicBlock *stack_allocate = nullptr;
    llvm::BasicBlock *runtime_allocate = nullptr;
    llvm::BasicBlock *allocation_ready = nullptr;
    llvm::Value *stack_storage = nullptr;
    if (bounded_stack_candidate) {
      reserved_slice_stack_bytes_ += maximum_stack_backing_bytes;
      stack_allocate =
          llvm::BasicBlock::Create(artifact_.context, "allocate.pointer.stack", function);
      runtime_allocate =
          llvm::BasicBlock::Create(artifact_.context, "allocate.pointer.heap", function);
      allocation_ready =
          llvm::BasicBlock::Create(artifact_.context, "allocate.pointer.ready", function);
      const std::uint64_t maximum_elements = maximum_stack_backing_bytes / element_size;
      builder_.CreateCondBr(
          builder_.CreateICmpULE(capacity, llvm::ConstantInt::get(i64, maximum_elements),
                                 "allocate.pointer.stack.bounded"),
          stack_allocate, runtime_allocate);
      builder_.SetInsertPoint(stack_allocate);
      auto *backing =
          builder_.CreateAlloca(native_element, capacity, "allocate.pointer.stack.data");
      backing->setAlignment(llvm::Align(element_alignment));
      llvm::Value *bytes =
          element_size == 1U
              ? capacity
              : builder_.CreateMul(capacity, llvm::ConstantInt::get(i64, element_size),
                                   "allocate.pointer.stack.bytes", false, false);
      builder_.CreateMemSet(backing,
                            llvm::ConstantInt::get(llvm::Type::getInt8Ty(artifact_.context), 0),
                            bytes, llvm::MaybeAlign(element_alignment));
      stack_storage = backing;
      builder_.CreateBr(allocation_ready);
      builder_.SetInsertPoint(runtime_allocate);
    }
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {header_type, pointer, i64, pointer});
    llvm::AllocaInst *result_storage = builder_.CreateAlloca(pointer, nullptr, "allocate.result");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         result_storage);
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "allocate.frame");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 2));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(capacity, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(result_storage, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Allocate scalar-slice requires normal and panic successors");
    }
    llvm::BasicBlock *success =
        llvm::BasicBlock::Create(artifact_.context, "allocate.success", function);
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "allocate.runtime.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)), success,
                          runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, capacity, llvm::ConstantInt::get(i64, 0), call);
    builder_.SetInsertPoint(success);
    llvm::Value *allocated = builder_.CreateLoad(pointer, result_storage, "allocate.data");
    if (bounded_stack_candidate) {
      builder_.CreateBr(allocation_ready);
      builder_.SetInsertPoint(allocation_ready);
      auto *selected = builder_.CreatePHI(pointer, 2, "allocate.pointer.selected");
      selected->addIncoming(stack_storage, stack_allocate);
      selected->addIncoming(allocated, success);
      allocated = selected;
    }
    llvm::Value *slice = llvm::UndefValue::get(slice_type);
    slice = builder_.CreateInsertValue(slice, allocated, 0, "allocate.slice.data");
    slice = builder_.CreateInsertValue(slice, length, 1, "allocate.slice.length");
    slice = builder_.CreateInsertValue(slice, capacity, 2, "allocate.slice.capacity");
    builder_.CreateStore(slice, destination_storage);
    builder_.CreateBr(edgeTarget(*normal));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerTypedCopy(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 1U ||
        terminator.edges.front().kind != mir::core::EdgeKind::Normal) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "TypedCopy MIR adapter has an invalid arity");
    }
    const mir::core::Operand &argument = terminator.arguments.front();
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *source =
        argument.kind == mir::core::OperandKind::Constant ? nullptr : placePointer(argument.place);
    llvm::Value *result = placePointer(destination);
    llvm::GlobalVariable *descriptor = typeDescriptor(argument.type, {});
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (source == nullptr || result == nullptr || descriptor == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "TypedCopy requires supported addressable operands and a descriptor");
    llvm::StructType *header_type =
        llvm::StructType::get(artifact_.context, {i32, i32, i32, i32, pointer});
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {header_type, pointer, pointer, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "typed.copy.frame");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    llvm::Value *header = builder_.CreateStructGEP(frame_type, frame, 0);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 0),
                         builder_.CreateStructGEP(header_type, header, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(header_type, header, 1));
    builder_.CreateStore(llvm::ConstantInt::get(i32, 1),
                         builder_.CreateStructGEP(header_type, header, 2));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(result, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(source, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    if (!call->getType()->isVoidTy())
      return failure(BackendErrorCode::InvalidABI,
                     "TypedCopy provider must preserve the frozen void ABI");
    builder_.CreateBr(edgeTarget(terminator.edges.front()));
    return BackendStatus::success(std::monostate{});
  }

  StackMapPlacement *stackMapPlacement(const mir::core::Terminator &terminator) noexcept {
    auto found = std::find_if(
        stack_map_placements_.begin(), stack_map_placements_.end(),
        [&](const StackMapPlacement &placement) { return placement.allocation == &terminator; });
    return found == stack_map_placements_.end() ? nullptr : &*found;
  }

  [[nodiscard]] bool mapOperandUsesStackPlacement(const mir::core::Operand &operand) const {
    if (operand.kind == mir::core::OperandKind::Constant ||
        operand.place.kind != mir::core::PlaceKind::Local || !operand.place.projections.empty()) {
      return false;
    }
    return std::any_of(
        stack_map_placements_.begin(), stack_map_placements_.end(),
        [&](const StackMapPlacement &placement) {
          if (placement.allocation == nullptr || placement.allocation->destinations.empty())
            return false;
          std::set<mir::core::LocalID> aliases{placement.allocation->destinations.front().local};
          bool changed = true;
          while (changed) {
            changed = false;
            for (const mir::core::BasicBlock &block : source_.blocks) {
              for (const mir::core::Statement &statement : block.statements) {
                if (statement.kind != mir::core::StatementKind::Assign ||
                    statement.destination.kind != mir::core::PlaceKind::Local ||
                    !statement.destination.projections.empty() ||
                    statement.destination.type.shape != mir::core::TypeShape::Map ||
                    statement.value.kind != mir::core::RvalueKind::Use ||
                    statement.value.operands.size() != 1U)
                  continue;
                const mir::core::Operand &source = statement.value.operands.front();
                if (source.kind == mir::core::OperandKind::Constant ||
                    source.place.kind != mir::core::PlaceKind::Local ||
                    !source.place.projections.empty() ||
                    aliases.find(source.place.local) == aliases.end())
                  continue;
                changed |= aliases.insert(statement.destination.local).second;
              }
            }
          }
          return aliases.find(operand.place.local) != aliases.end();
        });
  }

  [[nodiscard]] bool functionUsesMapRange() const {
    return std::any_of(source_.blocks.begin(), source_.blocks.end(),
                       [](const mir::core::BasicBlock &block) {
                         return block.terminator.kind == mir::core::TerminatorKind::Runtime &&
                                block.terminator.runtime_op ==
                                    mir::core::RuntimeOp::MapRangeNext;
                       });
  }

  BackendStatus emitStackMapDestruction() {
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::mapabi::destroyStackProviderSymbolV1,
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), {pointer}, false));
    auto *function = llvm::cast<llvm::Function>(provider.getCallee());
    function->addFnAttr(llvm::Attribute::NoUnwind);
    for (auto placement = stack_map_placements_.rbegin(); placement != stack_map_placements_.rend();
         ++placement) {
      llvm::Value *active = builder_.CreateLoad(pointer, placement->active, "map.stack.destroy");
      builder_.CreateCall(provider, {active});
    }
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapMake(const mir::core::Terminator &terminator) {
    const bool hinted = terminator.runtime_op == mir::core::RuntimeOp::MapMakeManagedHint;
    if (terminator.arguments.size() != (hinted ? 1U : 0U) || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U) {
      return failure(BackendErrorCode::UnsupportedMIR, "MapMake MIR adapter has an invalid arity");
    }
    const mir::core::Place &destination = terminator.destinations.front();
    llvm::Value *destination_storage = placePointer(destination);
    mir::core::TypeRef key{destination.type.key_id, destination.type.key_shape};
    key.integer_bits = destination.type.key_integer_bits;
    key.integer_signed = destination.type.key_integer_signed;
    mir::core::TypeRef value{destination.type.element_id, destination.type.element_shape};
    value.integer_bits = destination.type.element_integer_bits;
    value.integer_signed = destination.type.element_integer_signed;
    if (destination.type.element_types.size() == 2U) {
      key = destination.type.element_types[0];
      value = destination.type.element_types[1];
    }
    llvm::GlobalVariable *key_descriptor =
        typeDescriptor(key, "map.key." + std::to_string(key.id.value()));
    llvm::GlobalVariable *value_descriptor =
        typeDescriptor(value, "map.value." + std::to_string(value.id.value()));
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::Value *hint = llvm::ConstantInt::get(i64, 0);
    if (hinted) {
      hint = operand(terminator.arguments.front());
      if (hint == nullptr || !hint->getType()->isIntegerTy())
        return failure(BackendErrorCode::UnsupportedMIR,
                       "MapMake hint requires a checked integer operand");
      if (hint->getType() != i64) {
        hint = builder_.CreateIntCast(hint, i64, terminator.arguments.front().type.integer_signed,
                                      "map.make.hint.native");
      }
      if (terminator.arguments.front().type.integer_signed) {
        hint = builder_.CreateSelect(
            builder_.CreateICmpSLT(hint, llvm::ConstantInt::getSigned(i64, 0)),
            llvm::ConstantInt::get(i64, 0), hint, "map.make.hint.nonnegative");
      }
    }
    if (destination_storage == nullptr || key_descriptor == nullptr || value_descriptor == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapMake requires supported key/value descriptors");
    const bool managed = terminator.runtime_op == mir::core::RuntimeOp::MapMakeManaged || hinted;
    llvm::CallInst *call = nullptr;
    if (StackMapPlacement *placement = stackMapPlacement(terminator); placement != nullptr) {
      llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
          hinted ? runtime::mapabi::makeStackProviderSymbolV4
                 : runtime::mapabi::makeStackProviderSymbolV2,
          llvm::FunctionType::get(
              i32,
              hinted ? std::vector<llvm::Type *>{pointer, pointer, pointer, i64, pointer, i64,
                                                 pointer}
                     : std::vector<llvm::Type *>{pointer, pointer, pointer, pointer, pointer},
              false));
      auto *function = llvm::cast<llvm::Function>(provider.getCallee());
      function->addFnAttr(llvm::Attribute::NoUnwind);
      llvm::Value *null_runtime =
          llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
      call = hinted ? builder_.CreateCall(provider, {null_runtime, key_descriptor, value_descriptor,
                                                     hint, placement->storage,
                                                     llvm::ConstantInt::get(i64,
                                                                            placement->storage_bytes),
                                                     placement->active})
                    : builder_.CreateCall(provider, {null_runtime, key_descriptor, value_descriptor,
                                                     placement->storage, placement->active});
      builder_.CreateStore(builder_.CreateLoad(pointer, placement->active, "map.stack.result"),
                           destination_storage);
    } else {
      llvm::StructType *frame_type =
          hinted ? llvm::StructType::get(artifact_.context,
                                         {i32, i32, pointer, pointer, pointer, pointer, i64})
                 : llvm::StructType::get(artifact_.context,
                                         {i32, i32, pointer, pointer, pointer, pointer});
      llvm::AllocaInst *frame = builder_.CreateAlloca(
          frame_type, nullptr, managed ? "map.make.frame.v2" : "map.make.frame.v1");
      builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
      builder_.CreateStore(llvm::ConstantInt::get(i32, hinted    ? 3
                                                       : managed ? 2
                                                                 : 1),
                           builder_.CreateStructGEP(frame_type, frame, 0));
      const std::uint64_t frame_size =
          artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
      builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                           builder_.CreateStructGEP(frame_type, frame, 1));
      builder_.CreateStore(key_descriptor, builder_.CreateStructGEP(frame_type, frame, 3));
      builder_.CreateStore(value_descriptor, builder_.CreateStructGEP(frame_type, frame, 4));
      builder_.CreateStore(destination_storage, builder_.CreateStructGEP(frame_type, frame, 5));
      if (hinted)
        builder_.CreateStore(hint, builder_.CreateStructGEP(frame_type, frame, 6));
      call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    }
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapMake requires normal and panic successors");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "map.make.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus,
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapStatusEdges(const mir::core::Terminator &terminator, llvm::Value *status,
                                    std::string_view failure_name) {
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "map operation requires normal and panic successors");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure = llvm::BasicBlock::Create(
        artifact_.context, llvm::StringRef(failure_name.data(), failure_name.size()), function);
    builder_.CreateCondBr(
        builder_.CreateICmpEQ(status,
                              llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), 0)),
        edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus,
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), status);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapLookup(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 2U || terminator.destinations.size() != 2U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapLookup MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments[0]);
    llvm::Value *key = terminator.arguments[1].kind == mir::core::OperandKind::Constant
                           ? nullptr
                           : placePointer(terminator.arguments[1].place);
    llvm::Value *value = placePointer(terminator.destinations[0]);
    llvm::Value *found = placePointer(terminator.destinations[1]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (map == nullptr || !map->getType()->isPointerTy() || key == nullptr || value == nullptr ||
        found == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapLookup requires supported addressable key/value/ok storage");
    const mir::core::TypeRef &key_type = terminator.arguments[1].type;
    const mir::core::TypeRef &value_type = terminator.destinations[0].type;
    llvm::Type *lowered_key_type = llvmType(artifact_.context, key_type);
    llvm::Type *lowered_value_type = llvmType(artifact_.context, value_type);
    const bool direct_pointer_value =
        (value_type.shape == mir::core::TypeShape::Map ||
         value_type.shape == mir::core::TypeShape::Pointer ||
         value_type.shape == mir::core::TypeShape::UnsafePointer) &&
        lowered_value_type != nullptr && lowered_value_type->isPointerTy() &&
        key_type.shape == mir::core::TypeShape::Int && lowered_key_type != nullptr &&
        lowered_key_type->isIntegerTy(64);
    const bool regular = staticallyRegularMapType(key_type) &&
                         staticallyRegularMapType(value_type) && lowered_key_type != nullptr &&
                         lowered_key_type->isSized() && lowered_value_type != nullptr &&
                         lowered_value_type->isSized();
    const bool direct_interface = key_type.shape == mir::core::TypeShape::Interface &&
                                  staticallyRegularMapType(value_type) &&
                                  lowered_key_type != nullptr && lowered_key_type->isSized() &&
                                  lowered_value_type != nullptr && lowered_value_type->isSized();
    const bool fast_string = key_type.shape == mir::core::TypeShape::String &&
                             staticallyRegularMapType(value_type) && lowered_key_type != nullptr &&
                             lowered_key_type->isSized() && lowered_value_type != nullptr &&
                             lowered_value_type->isSized();
    if (regular || direct_interface || fast_string || direct_pointer_value) {
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      const llvm::DataLayout &layout = artifact_.module->getDataLayout();
      const std::uint64_t key_size = layout.getTypeAllocSize(lowered_key_type).getFixedValue();
      const std::uint64_t value_size = layout.getTypeAllocSize(lowered_value_type).getFixedValue();
      if (fast_string) {
        const bool trusted = mapOperandUsesStackPlacement(terminator.arguments.front());
        llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
            trusted ? runtime::mapabi::lookupFastStringTrustedProviderSymbolV6
                    : runtime::mapabi::lookupFastStringProviderSymbolV5,
            llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer, i64}, false));
        auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
        provider_function->addFnAttr(llvm::Attribute::NoUnwind);
        ++artifact_.lowering_audit.runtime_declarations;
        llvm::CallInst *call = builder_.CreateCall(
            provider, {map, key, value, found, llvm::ConstantInt::get(i64, value_size)});
        return lowerMapStatusEdges(terminator, call, "map.lookup.faststr.status");
      }
      const bool fast64 = (regular || direct_pointer_value) &&
                          key_type.shape == mir::core::TypeShape::Int &&
                          lowered_key_type->isIntegerTy(64) && key_size == sizeof(std::uint64_t);
      if (fast64) {
        const bool trusted = mapOperandUsesStackPlacement(terminator.arguments.front());
        if (value_size == sizeof(std::uint64_t)) {
          llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
              trusted ? runtime::mapabi::lookupFast64WordTrustedProviderSymbolV7
                      : runtime::mapabi::lookupFast64WordProviderSymbolV7,
              llvm::FunctionType::get(i32, {pointer, i64, pointer, pointer}, false));
          auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
          provider_function->addFnAttr(llvm::Attribute::NoUnwind);
          ++artifact_.lowering_audit.runtime_declarations;
          llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.key.fast64x64");
          llvm::CallInst *call =
              builder_.CreateCall(provider, {map, key_value, value, found});
          return lowerMapStatusEdges(terminator, call, "map.lookup.fast64x64.status");
        }
        llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
            trusted ? runtime::mapabi::lookupFast64TrustedProviderSymbolV6
                    : runtime::mapabi::lookupFast64ProviderSymbolV5,
            llvm::FunctionType::get(i32, {pointer, i64, pointer, pointer, i64}, false));
        auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
        provider_function->addFnAttr(llvm::Attribute::NoUnwind);
        ++artifact_.lowering_audit.runtime_declarations;
        llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.key.fast64");
        llvm::CallInst *call = builder_.CreateCall(
            provider, {map, key_value, value, found, llvm::ConstantInt::get(i64, value_size)});
        return lowerMapStatusEdges(terminator, call, "map.lookup.fast64.status");
      }
      llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
          regular ? runtime::mapabi::lookupRegularProviderSymbolV4
                  : runtime::mapabi::lookupInterfaceProviderSymbolV4,
          llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer, i64, i64}, false));
      auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
      provider_function->addFnAttr(llvm::Attribute::NoUnwind);
      ++artifact_.lowering_audit.runtime_declarations;
      llvm::CallInst *call = builder_.CreateCall(
          provider, {map, key, value, found, llvm::ConstantInt::get(i64, key_size),
                     llvm::ConstantInt::get(i64, value_size)});
      return lowerMapStatusEdges(terminator, call, "map.lookup.status");
    }
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::mapabi::lookupProviderSymbolV3,
        llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer, pointer}, false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::Value *default_runtime =
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    llvm::CallInst *call = builder_.CreateCall(provider, {default_runtime, map, key, value, found});
    return lowerMapStatusEdges(terminator, call, "map.lookup.status");
  }

  BackendStatus lowerMapInsert(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 3U || !terminator.destinations.empty() ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapInsert MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments[0]);
    llvm::Value *key = terminator.arguments[1].kind == mir::core::OperandKind::Constant
                           ? nullptr
                           : placePointer(terminator.arguments[1].place);
    llvm::Value *value = terminator.arguments[2].kind == mir::core::OperandKind::Constant
                             ? nullptr
                             : placePointer(terminator.arguments[2].place);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (map == nullptr || !map->getType()->isPointerTy() || key == nullptr || value == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapInsert requires supported addressable key/value storage");
    const mir::core::TypeRef &key_type = terminator.arguments[1].type;
    const mir::core::TypeRef &value_type = terminator.arguments[2].type;
    llvm::Type *lowered_key_type = llvmType(artifact_.context, key_type);
    llvm::Type *lowered_value_type = llvmType(artifact_.context, value_type);
    const bool direct_pointer_value =
        (value_type.shape == mir::core::TypeShape::Map ||
         value_type.shape == mir::core::TypeShape::Pointer ||
         value_type.shape == mir::core::TypeShape::UnsafePointer) &&
        lowered_value_type != nullptr && lowered_value_type->isPointerTy() &&
        key_type.shape == mir::core::TypeShape::Int && lowered_key_type != nullptr &&
        lowered_key_type->isIntegerTy(64);
    const bool regular = staticallyRegularMapType(key_type) &&
                         staticallyRegularMapType(value_type) && lowered_key_type != nullptr &&
                         lowered_key_type->isSized() && lowered_value_type != nullptr &&
                         lowered_value_type->isSized();
    const bool direct_interface = key_type.shape == mir::core::TypeShape::Interface &&
                                  staticallyRegularMapType(value_type) &&
                                  lowered_key_type != nullptr && lowered_key_type->isSized() &&
                                  lowered_value_type != nullptr && lowered_value_type->isSized();
    const bool fast_string = key_type.shape == mir::core::TypeShape::String &&
                             staticallyRegularMapType(value_type) && lowered_key_type != nullptr &&
                             lowered_key_type->isSized() && lowered_value_type != nullptr &&
                             lowered_value_type->isSized();
    if (regular || direct_interface || fast_string || direct_pointer_value) {
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      const llvm::DataLayout &layout = artifact_.module->getDataLayout();
      const std::uint64_t key_size = layout.getTypeAllocSize(lowered_key_type).getFixedValue();
      const std::uint64_t value_size = layout.getTypeAllocSize(lowered_value_type).getFixedValue();
      if (fast_string) {
        const bool trusted = mapOperandUsesStackPlacement(terminator.arguments.front());
        llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
            trusted ? runtime::mapabi::assignFastStringTrustedProviderSymbolV6
                    : runtime::mapabi::assignFastStringProviderSymbolV5,
            llvm::FunctionType::get(i32, {pointer, pointer, pointer, i64}, false));
        auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
        provider_function->addFnAttr(llvm::Attribute::NoUnwind);
        ++artifact_.lowering_audit.runtime_declarations;
        llvm::CallInst *call = builder_.CreateCall(
            provider, {map, key, value, llvm::ConstantInt::get(i64, value_size)});
        return lowerMapStatusEdges(terminator, call, "map.insert.faststr.status");
      }
      const bool fast64 = (regular || direct_pointer_value) &&
                          key_type.shape == mir::core::TypeShape::Int &&
                          lowered_key_type->isIntegerTy(64) && key_size == sizeof(std::uint64_t);
      if (fast64) {
        const bool trusted = mapOperandUsesStackPlacement(terminator.arguments.front());
        const bool native_stack_map_value =
            trusted && !functionUsesMapRange() &&
            value_type.shape == mir::core::TypeShape::Map &&
            mapOperandUsesStackPlacement(terminator.arguments[2]);
        const bool pointer_free_no_range = trusted && regular && !functionUsesMapRange() &&
                                           value_size == sizeof(std::uint64_t);
        if (native_stack_map_value) {
          llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
              runtime::mapabi::assignFast64TrustedNativePointerProviderSymbolV7,
              llvm::FunctionType::get(i32, {pointer, i64, pointer}, false));
          auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
          provider_function->addFnAttr(llvm::Attribute::NoUnwind);
          ++artifact_.lowering_audit.runtime_declarations;
          llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.key.fast64.native");
          llvm::Value *pointer_value = builder_.CreateLoad(pointer, value, "map.value.native");
          llvm::CallInst *call =
              builder_.CreateCall(provider, {map, key_value, pointer_value});
          return lowerMapStatusEdges(terminator, call, "map.insert.fast64.native.status");
        }
        if (pointer_free_no_range) {
          llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
              runtime::mapabi::assignFast64TrustedPointerFreeProviderSymbolV7,
              llvm::FunctionType::get(i32, {pointer, i64, i64}, false));
          auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
          provider_function->addFnAttr(llvm::Attribute::NoUnwind);
          ++artifact_.lowering_audit.runtime_declarations;
          llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.key.fast64x64");
          llvm::Value *word_value = builder_.CreateLoad(i64, value, "map.value.fast64x64");
          llvm::CallInst *call = builder_.CreateCall(provider, {map, key_value, word_value});
          return lowerMapStatusEdges(terminator, call, "map.insert.fast64x64.status");
        }
        llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
            trusted ? runtime::mapabi::assignFast64TrustedProviderSymbolV6
                    : runtime::mapabi::assignFast64ProviderSymbolV5,
            llvm::FunctionType::get(i32, {pointer, i64, pointer, i64}, false));
        auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
        provider_function->addFnAttr(llvm::Attribute::NoUnwind);
        ++artifact_.lowering_audit.runtime_declarations;
        llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.key.fast64");
        llvm::CallInst *call = builder_.CreateCall(
            provider, {map, key_value, value, llvm::ConstantInt::get(i64, value_size)});
        return lowerMapStatusEdges(terminator, call, "map.insert.fast64.status");
      }
      llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
          regular ? runtime::mapabi::assignRegularProviderSymbolV4
                  : runtime::mapabi::assignInterfaceProviderSymbolV4,
          llvm::FunctionType::get(i32, {pointer, pointer, pointer, i64, i64}, false));
      auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
      provider_function->addFnAttr(llvm::Attribute::NoUnwind);
      ++artifact_.lowering_audit.runtime_declarations;
      llvm::CallInst *call =
          builder_.CreateCall(provider, {map, key, value, llvm::ConstantInt::get(i64, key_size),
                                         llvm::ConstantInt::get(i64, value_size)});
      return lowerMapStatusEdges(terminator, call, "map.insert.status");
    }
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::mapabi::assignProviderSymbolV3,
        llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer}, false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::Value *default_runtime =
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    llvm::CallInst *call = builder_.CreateCall(provider, {default_runtime, map, key, value});
    return lowerMapStatusEdges(terminator, call, "map.insert.status");
  }

  BackendStatus lowerMapLength(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapLength MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments[0]);
    llvm::Value *result = placePointer(terminator.destinations[0]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    if (map == nullptr || !map->getType()->isPointerTy() || result == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapLength requires a map and addressable integer result");
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapLength requires normal and panic successors");
    (void)panic;
    llvm::Type *word = llvm::Type::getInt64Ty(artifact_.context);
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::mapabi::lengthProviderSymbolV2, llvm::FunctionType::get(word, {pointer}, false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::CallInst *length = builder_.CreateCall(provider, {map}, "map.length.v2");
    builder_.CreateStore(length, result);
    builder_.CreateBr(edgeTarget(*normal));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapDelete(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 2U || !terminator.destinations.empty() ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapDelete MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments[0]);
    llvm::Value *key = terminator.arguments[1].kind == mir::core::OperandKind::Constant
                           ? nullptr
                           : placePointer(terminator.arguments[1].place);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (map == nullptr || !map->getType()->isPointerTy() || key == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapDelete requires a map and addressable key");
    const mir::core::TypeRef &key_type = terminator.arguments[1].type;
    const mir::core::TypeRef &map_type = terminator.arguments[0].type;
    llvm::Type *lowered_key_type = llvmType(artifact_.context, key_type);
    mir::core::TypeRef map_value{map_type.element_id, map_type.element_shape};
    map_value.integer_bits = map_type.element_integer_bits;
    map_value.integer_signed = map_type.element_integer_signed;
    if (map_type.element_types.size() == 2U)
      map_value = map_type.element_types[1];
    const bool trusted_map_layout = map_type.shape == mir::core::TypeShape::Map &&
                                    staticallyRegularMapType(key_type) &&
                                    staticallyRegularMapType(map_value);
    const bool trusted_fast64 =
        trusted_map_layout && mapOperandUsesStackPlacement(terminator.arguments.front()) &&
        staticallyRegularMapType(key_type) && key_type.shape == mir::core::TypeShape::Int &&
        lowered_key_type != nullptr && lowered_key_type->isIntegerTy(64);
    llvm::CallInst *call = nullptr;
    if (trusted_fast64) {
      llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
      llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
          runtime::mapabi::deleteFast64TrustedProviderSymbolV6,
          llvm::FunctionType::get(i32, {pointer, i64}, false));
      auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
      provider_function->addFnAttr(llvm::Attribute::NoUnwind);
      ++artifact_.lowering_audit.runtime_declarations;
      llvm::Value *key_value = builder_.CreateLoad(i64, key, "map.delete.key.fast64");
      call = builder_.CreateCall(provider, {map, key_value});
    } else {
      llvm::StructType *frame_type =
          llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer, pointer});
      llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "map.delete.frame.v1");
      builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
      builder_.CreateStore(llvm::ConstantInt::get(i32, 1),
                           builder_.CreateStructGEP(frame_type, frame, 0));
      const std::uint64_t frame_size =
          artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
      builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                           builder_.CreateStructGEP(frame_type, frame, 1));
      builder_.CreateStore(map, builder_.CreateStructGEP(frame_type, frame, 3));
      builder_.CreateStore(key, builder_.CreateStructGEP(frame_type, frame, 4));
      call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    }
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapDelete requires normal and panic successors");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "map.delete.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus,
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapClear(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || !terminator.destinations.empty() ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR, "MapClear MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments[0]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (map == nullptr || !map->getType()->isPointerTy())
      return failure(BackendErrorCode::UnsupportedMIR, "MapClear requires a map operand");
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "map.clear.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(map, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapClear requires normal and panic successors");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "map.clear.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus,
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerMapRangeNext(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 4U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapRangeNext MIR adapter has an invalid arity");
    llvm::Value *map = operand(terminator.arguments.front());
    llvm::Value *cursor = placePointer(terminator.destinations[0]);
    llvm::Value *key = placePointer(terminator.destinations[1]);
    llvm::Value *value = placePointer(terminator.destinations[2]);
    llvm::Value *valid = placePointer(terminator.destinations[3]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (map == nullptr || !map->getType()->isPointerTy() || cursor == nullptr || key == nullptr ||
        value == nullptr || valid == nullptr || cursor->getType()->getPointerAddressSpace() != 0 ||
        terminator.destinations[0].type.integer_bits != 64U) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapRangeNext requires map and addressable cursor/key/value/valid storage");
    }
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::mapabi::rangeNextProviderSymbolV3,
        llvm::FunctionType::get(i32, {pointer, pointer, pointer, pointer, pointer, pointer},
                                false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::Value *default_runtime =
        llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    llvm::CallInst *call =
        builder_.CreateCall(provider, {default_runtime, map, cursor, key, value, valid});
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "MapRangeNext requires normal and panic successors");
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "map.range.next.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, builder_.CreateLoad(i64, cursor),
                llvm::ConstantInt::get(i64, 0), call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerSliceClear(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || !terminator.destinations.empty() ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceClear MIR adapter has an invalid arity");
    const mir::core::Operand &argument = terminator.arguments.front();
    llvm::Value *slice = operand(argument);
    mir::core::TypeRef element{argument.type.element_id, argument.type.element_shape};
    element.integer_bits = argument.type.element_integer_bits;
    element.integer_signed = argument.type.element_integer_signed;
    if (!argument.type.element_types.empty())
      element = argument.type.element_types.front();
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (slice == nullptr || !slice->getType()->isStructTy())
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceClear requires a concrete slice shell");
    llvm::Value *data = builder_.CreateExtractValue(slice, 0, "slice.clear.data");
    llvm::Value *length = builder_.CreateExtractValue(slice, 1, "slice.clear.length");
    if (!data->getType()->isPointerTy() || length->getType() != i64)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceClear slice shell does not match the production ABI");
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceClear requires normal and panic successors");
    if (knownPointerFree(element)) {
      llvm::Type *element_type = llvmType(artifact_.context, element);
      if (element_type == nullptr || !element_type->isSized())
        return failure(BackendErrorCode::UnsupportedMIR,
                       "pointer-free SliceClear element has no fixed LLVM layout");
      const std::uint64_t element_size =
          artifact_.module->getDataLayout().getTypeAllocSize(element_type).getFixedValue();
      llvm::Value *bytes =
          element_size == 1U ? length
                             : builder_.CreateMul(length, llvm::ConstantInt::get(i64, element_size),
                                                  "slice.clear.bytes", false, false);
      builder_.CreateMemSet(data,
                            llvm::ConstantInt::get(llvm::Type::getInt8Ty(artifact_.context), 0),
                            bytes, llvm::MaybeAlign(1));
      builder_.CreateBr(edgeTarget(*normal));
      return BackendStatus::success(std::monostate{});
    }
    llvm::GlobalVariable *descriptor = typeDescriptor(element, {});
    if (descriptor == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "pointer-bearing SliceClear requires an element descriptor");
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer, pointer, i64});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "slice.clear.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, 1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 3));
    builder_.CreateStore(data, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(length, builder_.CreateStructGEP(frame_type, frame, 5));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "slice.clear.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, length, llvm::ConstantInt::get(i64, 0), call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerSliceCopy(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 2U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceCopy MIR adapter has an invalid arity");
    llvm::Value *destination = operand(terminator.arguments[0]);
    llvm::Value *source = operand(terminator.arguments[1]);
    llvm::Value *copied = placePointer(terminator.destinations.front());
    mir::core::TypeRef element{terminator.arguments[0].type.element_id,
                               terminator.arguments[0].type.element_shape};
    element.integer_bits = terminator.arguments[0].type.element_integer_bits;
    element.integer_signed = terminator.arguments[0].type.element_integer_signed;
    if (!terminator.arguments[0].type.element_types.empty())
      element = terminator.arguments[0].type.element_types.front();
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::StructType *slice_type = llvm::StructType::get(artifact_.context, {pointer, i64, i64});
    if (destination == nullptr || source == nullptr || copied == nullptr ||
        destination->getType() != slice_type || source->getType() != slice_type)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceCopy requires exact slice shells and result storage");
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "SliceCopy requires normal and panic successors");
    if (knownPointerFree(element)) {
      llvm::Type *element_type = llvmType(artifact_.context, element);
      llvm::Type *result_type = llvmType(artifact_.context, terminator.destinations.front().type);
      if (element_type == nullptr || !element_type->isSized() || result_type == nullptr ||
          !result_type->isIntegerTy())
        return failure(BackendErrorCode::UnsupportedMIR,
                       "pointer-free SliceCopy requires fixed element and integer result layouts");
      llvm::Value *destination_data =
          builder_.CreateExtractValue(destination, 0, "slice.copy.destination.data");
      llvm::Value *destination_length =
          builder_.CreateExtractValue(destination, 1, "slice.copy.destination.length");
      llvm::Value *source_data = builder_.CreateExtractValue(source, 0, "slice.copy.source.data");
      llvm::Value *source_length =
          builder_.CreateExtractValue(source, 1, "slice.copy.source.length");
      llvm::Value *count =
          builder_.CreateSelect(builder_.CreateICmpULT(destination_length, source_length),
                                destination_length, source_length, "slice.copy.count");
      const std::uint64_t element_size =
          artifact_.module->getDataLayout().getTypeAllocSize(element_type).getFixedValue();
      llvm::Value *bytes =
          element_size == 1U ? count
                             : builder_.CreateMul(count, llvm::ConstantInt::get(i64, element_size),
                                                  "slice.copy.bytes", false, false);
      builder_.CreateMemMove(destination_data, llvm::MaybeAlign(1), source_data,
                             llvm::MaybeAlign(1), bytes);
      llvm::Value *stored_count =
          count->getType() == result_type
              ? count
              : builder_.CreateIntCast(count, result_type, false, "slice.copy.result");
      builder_.CreateStore(stored_count, copied);
      builder_.CreateBr(edgeTarget(*normal));
      return BackendStatus::success(std::monostate{});
    }
    llvm::GlobalVariable *descriptor = typeDescriptor(element, {});
    if (descriptor == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "pointer-bearing SliceCopy requires an element descriptor");
    llvm::StructType *frame_type = llvm::StructType::get(
        artifact_.context, {i32, i32, pointer, pointer, slice_type, slice_type, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "slice.copy.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::sliceabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 3));
    builder_.CreateStore(destination, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(source, builder_.CreateStructGEP(frame_type, frame, 5));
    builder_.CreateStore(copied, builder_.CreateStructGEP(frame_type, frame, 6));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *runtime_failure =
        llvm::BasicBlock::Create(artifact_.context, "slice.copy.status", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)),
                          edgeTarget(*normal), runtime_failure);
    builder_.SetInsertPoint(runtime_failure);
    llvm::Value *source_length = builder_.CreateExtractValue(source, 1, "slice.copy.source.length");
    emitGoPanic(panicabi::ReasonV1::RuntimeStatus, source_length, llvm::ConstantInt::get(i64, 0),
                call);
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus finishChannelCall(const mir::core::Terminator &terminator, llvm::Value *call,
                                  const mir::core::Place &status_destination) {
    llvm::Value *status_storage = placePointer(status_destination);
    llvm::Type *status_type = llvmType(artifact_.context, status_destination.type);
    if (call == nullptr || call->getType() != llvm::Type::getInt32Ty(artifact_.context) ||
        status_storage == nullptr || status_type == nullptr || !status_type->isIntegerTy()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "channel provider requires an addressable integer status destination");
    }
    llvm::Value *stored_status =
        status_type == call->getType()
            ? static_cast<llvm::Value *>(call)
            : builder_.CreateIntCast(call, status_type, true, "channel.status.value");
    builder_.CreateStore(stored_status, status_storage);
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Normal)
        normal = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic = &edge;
    }
    if (normal == nullptr || panic == nullptr || terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "channel provider requires exact normal and panic successors");
    if (!lazy_channel_language_frame_) {
      builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(call->getType(), 0)),
                            edgeTarget(*normal), edgeTarget(*panic));
      return BackendStatus::success(std::monostate{});
    }
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *prepare_panic =
        llvm::BasicBlock::Create(artifact_.context, "channel.lazy.frame.panic", function);
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(call->getType(), 0)),
                          edgeTarget(*normal), prepare_panic);
    builder_.SetInsertPoint(prepare_panic);
    if (auto entered = ensureLanguageFrameEntered(); !entered)
      return entered;
    builder_.CreateBr(edgeTarget(*panic));
    return BackendStatus::success(std::monostate{});
  }

  mir::core::TypeRef channelElement(const mir::core::TypeRef &channel) const {
    mir::core::TypeRef element{channel.element_id, channel.element_shape};
    element.integer_bits = channel.element_integer_bits;
    element.integer_signed = channel.element_integer_signed;
    if (!channel.element_types.empty())
      element = channel.element_types.front();
    return element;
  }

  BackendStatus lowerChannelMake(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 2U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelMake MIR adapter has an invalid arity");
    llvm::Value *capacity = operand(terminator.arguments.front());
    llvm::Value *channel = placePointer(terminator.destinations[0]);
    const mir::core::TypeRef element = channelElement(terminator.destinations[0].type);
    llvm::GlobalVariable *descriptor = typeDescriptor(element, {});
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    if (capacity == nullptr || !capacity->getType()->isIntegerTy() || channel == nullptr ||
        descriptor == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelMake requires capacity, element descriptor, and channel storage");
    if (capacity->getType() != i64)
      capacity = builder_.CreateIntCast(
          capacity, i64, terminator.arguments.front().type.integer_signed, "channel.capacity");
    const bool managed = terminator.runtime_op == mir::core::RuntimeOp::ChannelMakeManaged;
    if (managed) {
      llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
          runtime::channelabi::makeProviderSymbolV3,
          llvm::FunctionType::get(i32, {pointer, i64, pointer}, false));
      auto *function = llvm::cast<llvm::Function>(provider.getCallee());
      function->addFnAttr(llvm::Attribute::NoUnwind);
      ++artifact_.lowering_audit.runtime_declarations;
      llvm::CallInst *call = builder_.CreateCall(provider, {descriptor, capacity, channel});
      return finishChannelCall(terminator, call, terminator.destinations[1]);
    }
    llvm::StructType *frame_type = llvm::StructType::get(
        artifact_.context, {i32, i32, pointer, pointer, pointer, i64, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(
        frame_type, nullptr, managed ? "channel.make.frame.v2" : "channel.make.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, managed ? runtime::channelabi::abiVersionV2
                                                             : runtime::channelabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(descriptor, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(capacity, builder_.CreateStructGEP(frame_type, frame, 5));
    builder_.CreateStore(channel, builder_.CreateStructGEP(frame_type, frame, 6));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    return finishChannelCall(terminator, call, terminator.destinations[1]);
  }

  BackendStatus lowerChannelMeasure(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 2U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelLength/Capacity MIR adapter has an invalid arity");
    llvm::Value *channel = operand(terminator.arguments.front());
    llvm::Value *result = placePointer(terminator.destinations[0]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (channel == nullptr || !channel->getType()->isPointerTy() || result == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelLength/Capacity require channel and result storage");
    llvm::StructType *frame_type =
        llvm::StructType::get(artifact_.context, {i32, i32, pointer, pointer});
    llvm::AllocaInst *frame =
        builder_.CreateAlloca(frame_type, nullptr, "channel.measure.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::channelabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(channel, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(result, builder_.CreateStructGEP(frame_type, frame, 3));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    return finishChannelCall(terminator, call, terminator.destinations[1]);
  }

  BackendStatus lowerChannelSend(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 2U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelSend MIR adapter has an invalid arity");
    llvm::Value *channel = operand(terminator.arguments[0]);
    llvm::Value *value = terminator.arguments[1].kind == mir::core::OperandKind::Constant
                             ? nullptr
                             : placePointer(terminator.arguments[1].place);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (channel == nullptr || !channel->getType()->isPointerTy() || value == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelSend requires channel and addressable value");
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::channelabi::sendProviderSymbolV2,
        llvm::FunctionType::get(i32, {pointer, pointer, i8}, false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    llvm::Value *blocking = llvm::ConstantInt::get(i8, 1);
    const StackMapSitePlan *stack_map_site = nullptr;
    if (gc_metadata_ != nullptr) {
      for (const StackMapSitePlan &site : gc_metadata_->sites) {
        if (site.block == current_block_ && site.operation == mir::core::RuntimeOp::ChannelSend) {
          if (stack_map_site != nullptr) {
            return failure(BackendErrorCode::InvalidGCMetadata,
                           "ChannelSend block owns more than one stack-map site");
          }
          stack_map_site = &site;
        }
      }
    }
    llvm::Value *call = nullptr;
    if (stack_map_site == nullptr) {
      call = builder_.CreateCall(provider, {channel, value, blocking});
    } else {
      // Mirror Go's ready/park split: an ordinary call first attempts the
      // operation without allowing suspension. Only WouldBlock reaches the
      // statepoint and copying-stack contract below. This applies to every
      // channel shape; readiness, not source syntax, selects the path.
      llvm::FunctionCallee try_provider = artifact_.module->getOrInsertFunction(
          runtime::channelabi::trySendProviderSymbolV3,
          llvm::FunctionType::get(i32, {pointer, pointer}, false));
      auto *try_function = llvm::cast<llvm::Function>(try_provider.getCallee());
      try_function->addFnAttr(llvm::Attribute::NoUnwind);
      ++artifact_.lowering_audit.runtime_declarations;
      llvm::CallInst *ready_status =
          builder_.CreateCall(try_provider, {channel, value}, "channel.send.try.status");
      llvm::Function *function = builder_.GetInsertBlock()->getParent();
      llvm::BasicBlock *ready =
          llvm::BasicBlock::Create(artifact_.context, "channel.send.ready", function);
      llvm::BasicBlock *slow =
          llvm::BasicBlock::Create(artifact_.context, "channel.send.park", function);
      llvm::BasicBlock *continued =
          llvm::BasicBlock::Create(artifact_.context, "channel.send.continue", function);
      builder_.CreateCondBr(
          builder_.CreateICmpEQ(
              ready_status,
              llvm::ConstantInt::get(
                  i32, static_cast<std::int32_t>(runtime::channelabi::StatusV1::WouldBlock))),
          slow, ready);
      builder_.SetInsertPoint(slow);
      if (lazy_channel_language_frame_) {
        if (auto entered = ensureLanguageFrameEntered(); !entered)
          return entered;
      }
      function_->setGC("statepoint-example");
      // A parked goroutine preserves callee-saved registers and relocates
      // stack slots relative to RBP. Make that physical contract explicit;
      // language-frame allocas must not be relied on to incidentally retain a
      // frame pointer after optimization.
      function_->addFnAttr("frame-pointer", "all");
      llvm::Type *gc_pointer = llvm::PointerType::get(artifact_.context, 1);
      std::vector<llvm::Value *> gc_arguments;
      gc_arguments.reserve(stack_map_site->location_locals.size() + 1U);
      for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
        const mir::core::LocalID local_id = stack_map_site->location_locals[index];
        const mir::core::LocalDecl *local = source_.local(local_id);
        llvm::Type *root_type = nullptr;
        llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
        if (local == nullptr ||
            (local->pointer_shape != mir::core::PointerShape::Managed &&
             local->pointer_shape != mir::core::PointerShape::Aggregate) ||
            storage == nullptr) {
          return failure(BackendErrorCode::InvalidGCMetadata,
                         "ChannelSend semantic root is not a managed pointer projection");
        }
        llvm::Value *root = builder_.CreateLoad(root_type, storage, local->name + ".channel.root");
        gc_arguments.push_back(
            builder_.CreateAddrSpaceCast(root, gc_pointer, "channel.send.gc.root"));
      }
      gc_arguments.push_back(
          builder_.CreateAddrSpaceCast(value, gc_pointer, "channel.send.gc.value"));
      llvm::CallInst *statepoint = builder_.CreateGCStatepointCall(
          stack_map_site->patchpoint_id, 0, provider, 0, {channel, value, blocking}, std::nullopt,
          std::nullopt, gc_arguments, "channel.send.statepoint");
      llvm::CallInst *slow_status = builder_.CreateGCResult(statepoint, i32, "channel.send.status");
      for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
        llvm::Type *root_type = nullptr;
        llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
        llvm::Value *relocated =
            builder_.CreateGCRelocate(statepoint, static_cast<int>(index), static_cast<int>(index),
                                      gc_pointer, "channel.send.relocated.root.gc");
        if (storage == nullptr) {
          return failure(BackendErrorCode::InvalidGCMetadata,
                         "ChannelSend managed root lost its pointer storage");
        }
        llvm::StoreInst *published = builder_.CreateStore(
            builder_.CreateAddrSpaceCast(relocated, root_type, "channel.send.relocated.root"),
            storage);
        published->setVolatile(true);
      }
      ++artifact_.lowering_audit.stack_map_intrinsics;
      llvm::BasicBlock *slow_completed = builder_.GetInsertBlock();
      builder_.CreateBr(continued);
      builder_.SetInsertPoint(ready);
      builder_.CreateBr(continued);
      builder_.SetInsertPoint(continued);
      llvm::PHINode *status = builder_.CreatePHI(i32, 2, "channel.send.merged.status");
      status->addIncoming(ready_status, ready);
      status->addIncoming(slow_status, slow_completed);
      call = status;
    }
    return finishChannelCall(terminator, call, terminator.destinations.front());
  }

  BackendStatus lowerChannelReceive(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 3U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelReceive MIR adapter has an invalid arity");
    llvm::Value *channel = operand(terminator.arguments.front());
    llvm::Value *value = placePointer(terminator.destinations[0]);
    llvm::Value *received = placePointer(terminator.destinations[1]);
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (channel == nullptr || !channel->getType()->isPointerTy() || value == nullptr ||
        received == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelReceive requires channel and addressable value/ok results");
    llvm::StructType *frame_type = llvm::StructType::get(
        artifact_.context, {i32, i32, pointer, pointer, pointer, i8, llvm::ArrayType::get(i8, 7)});
    llvm::AllocaInst *frame =
        builder_.CreateAlloca(frame_type, nullptr, "channel.receive.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::channelabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(channel, builder_.CreateStructGEP(frame_type, frame, 2));
    builder_.CreateStore(value, builder_.CreateStructGEP(frame_type, frame, 3));
    builder_.CreateStore(received, builder_.CreateStructGEP(frame_type, frame, 4));
    builder_.CreateStore(llvm::ConstantInt::get(i8, 1),
                         builder_.CreateStructGEP(frame_type, frame, 5));
    llvm::Value *status_storage = placePointer(terminator.destinations[2]);
    if (status_storage == nullptr)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelReceive requires addressable status storage");
    const StackMapSitePlan *stack_map_site = nullptr;
    if (gc_metadata_ != nullptr) {
      for (const StackMapSitePlan &site : gc_metadata_->sites) {
        if (site.block == current_block_ &&
            site.operation == mir::core::RuntimeOp::ChannelReceive) {
          if (stack_map_site != nullptr) {
            return failure(BackendErrorCode::InvalidGCMetadata,
                           "ChannelReceive block owns more than one stack-map site");
          }
          stack_map_site = &site;
        }
      }
    }
    if (stack_map_site == nullptr) {
      llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
      return finishChannelCall(terminator, call, terminator.destinations[2]);
    }
    function_->setGC("statepoint-example");
    function_->addFnAttr("frame-pointer", "all");
    llvm::Type *gc_pointer = llvm::PointerType::get(artifact_.context, 1);
    std::vector<llvm::Value *> gc_arguments;
    gc_arguments.reserve(stack_map_site->location_locals.size() + 3U);
    for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
      const mir::core::LocalID local_id = stack_map_site->location_locals[index];
      const mir::core::LocalDecl *local = source_.local(local_id);
      llvm::Type *root_type = nullptr;
      llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
      if (local == nullptr ||
          (local->pointer_shape != mir::core::PointerShape::Managed &&
           local->pointer_shape != mir::core::PointerShape::Aggregate) ||
          storage == nullptr) {
        return failure(BackendErrorCode::InvalidGCMetadata,
                       "ChannelReceive semantic root is not a managed pointer projection");
      }
      llvm::Value *root = builder_.CreateLoad(root_type, storage, local->name + ".channel.root");
      gc_arguments.push_back(
          builder_.CreateAddrSpaceCast(root, gc_pointer, "channel.receive.gc.root"));
    }
    const std::size_t relocation_base = gc_arguments.size();
    gc_arguments.push_back(
        builder_.CreateAddrSpaceCast(value, gc_pointer, "channel.receive.gc.value"));
    gc_arguments.push_back(
        builder_.CreateAddrSpaceCast(received, gc_pointer, "channel.receive.gc.ok"));
    gc_arguments.push_back(
        builder_.CreateAddrSpaceCast(status_storage, gc_pointer, "channel.receive.gc.status"));
    llvm::CallInst *statepoint = builder_.CreateGCStatepointCall(
        stack_map_site->patchpoint_id, 0, runtimeFunction(terminator), 0, {frame}, std::nullopt,
        std::nullopt, gc_arguments, "channel.receive.statepoint");
    llvm::CallInst *call = builder_.CreateGCResult(statepoint, i32, "channel.receive.status");
    for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
      llvm::Type *root_type = nullptr;
      llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
      llvm::Value *relocated =
          builder_.CreateGCRelocate(statepoint, static_cast<int>(index), static_cast<int>(index),
                                    gc_pointer, "channel.receive.relocated.root.gc");
      if (storage == nullptr) {
        return failure(BackendErrorCode::InvalidGCMetadata,
                       "ChannelReceive managed root lost its pointer storage");
      }
      llvm::StoreInst *published = builder_.CreateStore(
          builder_.CreateAddrSpaceCast(relocated, root_type, "channel.receive.relocated.root"),
          storage);
      published->setVolatile(true);
    }
    for (std::size_t index = 0; index < terminator.destinations.size(); ++index) {
      const mir::core::Place &destination = terminator.destinations[index];
      if (destination.kind != mir::core::PlaceKind::Local || !destination.projections.empty() ||
          !destination.local.isValid() || destination.local.value() > relocated_locals_.size()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "ChannelReceive statepoint requires direct local destinations");
      }
      llvm::Value *relocated = builder_.CreateGCRelocate(
          statepoint, static_cast<int>(relocation_base + index),
          static_cast<int>(relocation_base + index), gc_pointer, "channel.receive.relocated.gc");
      relocated_locals_[destination.local.value() - 1U] =
          builder_.CreateAddrSpaceCast(relocated, pointer, "channel.receive.relocated");
    }
    ++artifact_.lowering_audit.stack_map_intrinsics;
    return finishChannelCall(terminator, call, terminator.destinations[2]);
  }

  BackendStatus lowerChannelClose(const mir::core::Terminator &terminator) {
    if (terminator.arguments.size() != 1U || terminator.destinations.size() != 1U ||
        terminator.edges.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "ChannelClose MIR adapter has an invalid arity");
    llvm::Value *channel = operand(terminator.arguments.front());
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    if (channel == nullptr || !channel->getType()->isPointerTy())
      return failure(BackendErrorCode::UnsupportedMIR, "ChannelClose requires a channel operand");
    llvm::StructType *frame_type = llvm::StructType::get(artifact_.context, {i32, i32, pointer});
    llvm::AllocaInst *frame = builder_.CreateAlloca(frame_type, nullptr, "channel.close.frame.v1");
    builder_.CreateStore(llvm::ConstantAggregateZero::get(frame_type), frame);
    builder_.CreateStore(llvm::ConstantInt::get(i32, runtime::channelabi::abiVersionV1),
                         builder_.CreateStructGEP(frame_type, frame, 0));
    const std::uint64_t frame_size =
        artifact_.module->getDataLayout().getTypeAllocSize(frame_type).getFixedValue();
    builder_.CreateStore(llvm::ConstantInt::get(i32, frame_size),
                         builder_.CreateStructGEP(frame_type, frame, 1));
    builder_.CreateStore(channel, builder_.CreateStructGEP(frame_type, frame, 2));
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), {frame});
    return finishChannelCall(terminator, call, terminator.destinations.front());
  }

  BackendStatus lowerChannelSelect(const mir::core::Terminator &terminator) {
    if (!terminator.arguments.empty() || terminator.select_cases.size() > 65536U ||
        terminator.destinations.size() != 2U)
      return failure(BackendErrorCode::UnsupportedMIR,
                     "typed Select MIR adapter has an invalid arity");
    const mir::core::Edge *default_edge = nullptr;
    const mir::core::Edge *panic_edge = nullptr;
    std::vector<const mir::core::Edge *> case_edges(terminator.select_cases.size(), nullptr);
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Case && edge.case_index < case_edges.size())
        case_edges[edge.case_index] = &edge;
      else if (edge.kind == mir::core::EdgeKind::Default)
        default_edge = &edge;
      else if (edge.kind == mir::core::EdgeKind::Panic)
        panic_edge = &edge;
    }
    if (panic_edge == nullptr || (terminator.select_has_default != (default_edge != nullptr)) ||
        std::any_of(case_edges.begin(), case_edges.end(),
                    [](const mir::core::Edge *edge) { return edge == nullptr; })) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "typed Select requires exact Case/Default/Panic successors");
    }
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Type *i8 = llvm::Type::getInt8Ty(artifact_.context);
    llvm::Type *i32 = llvm::Type::getInt32Ty(artifact_.context);
    llvm::Type *i64 = llvm::Type::getInt64Ty(artifact_.context);
    llvm::ArrayType *reserved = llvm::ArrayType::get(i8, 7);
    llvm::StructType *case_type = llvm::StructType::get(
        artifact_.context, {pointer, pointer, pointer, pointer, i8, reserved});
    std::vector<std::pair<mir::core::Place, llvm::Value *>> relocation_values;
    const llvm::DataLayout &layout = artifact_.module->getDataLayout();
    if (layout.getTypeAllocSize(case_type).getFixedValue() !=
        sizeof(runtime::channelabi::SelectCaseV1)) {
      return failure(BackendErrorCode::InvalidABI,
                     "typed Select LLVM case layout disagrees with Channel ABI v1");
    }

    llvm::Value *cases = llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer));
    if (!terminator.select_cases.empty()) {
      llvm::ArrayType *cases_type = llvm::ArrayType::get(case_type, terminator.select_cases.size());
      llvm::AllocaInst *storage =
          builder_.CreateAlloca(cases_type, nullptr, "channel.select.cases.v1");
      builder_.CreateStore(llvm::ConstantAggregateZero::get(cases_type), storage);
      cases = storage;
      for (std::size_t index = 0; index < terminator.select_cases.size(); ++index) {
        const mir::core::SelectCase &select_case = terminator.select_cases[index];
        llvm::Value *entry = builder_.CreateInBoundsGEP(
            cases_type, storage,
            {llvm::ConstantInt::get(i32, 0), llvm::ConstantInt::get(i32, index)},
            "channel.select.case");
        llvm::Value *channel = operand(select_case.channel);
        llvm::Value *send_value = select_case.operation == mir::core::SelectCaseOperation::Send
                                      ? placePointer(select_case.send_value.place)
                                      : static_cast<llvm::Value *>(llvm::ConstantPointerNull::get(
                                            llvm::cast<llvm::PointerType>(pointer)));
        llvm::Value *receive_value =
            select_case.operation == mir::core::SelectCaseOperation::Receive
                ? placePointer(select_case.receive_value)
                : static_cast<llvm::Value *>(
                      llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)));
        llvm::Value *receive_ok = select_case.operation == mir::core::SelectCaseOperation::Receive
                                      ? placePointer(select_case.receive_ok)
                                      : static_cast<llvm::Value *>(llvm::ConstantPointerNull::get(
                                            llvm::cast<llvm::PointerType>(pointer)));
        if (channel == nullptr || !channel->getType()->isPointerTy() || send_value == nullptr ||
            receive_value == nullptr || receive_ok == nullptr) {
          return failure(BackendErrorCode::UnsupportedMIR,
                         "typed Select case has an unaddressable channel payload");
        }
        if (select_case.operation == mir::core::SelectCaseOperation::Send) {
          relocation_values.emplace_back(select_case.send_value.place, send_value);
        } else {
          relocation_values.emplace_back(select_case.receive_value, receive_value);
          relocation_values.emplace_back(select_case.receive_ok, receive_ok);
        }
        builder_.CreateStore(channel, builder_.CreateStructGEP(case_type, entry, 0));
        builder_.CreateStore(send_value, builder_.CreateStructGEP(case_type, entry, 1));
        builder_.CreateStore(receive_value, builder_.CreateStructGEP(case_type, entry, 2));
        builder_.CreateStore(receive_ok, builder_.CreateStructGEP(case_type, entry, 3));
        const auto operation = select_case.operation == mir::core::SelectCaseOperation::Send
                                   ? runtime::channelabi::SelectOperationV1::Send
                                   : runtime::channelabi::SelectOperationV1::Receive;
        builder_.CreateStore(llvm::ConstantInt::get(i8, static_cast<std::uint8_t>(operation)),
                             builder_.CreateStructGEP(case_type, entry, 4));
      }
    }

    llvm::Value *chosen = placePointer(terminator.destinations[0]);
    llvm::Value *status_storage = placePointer(terminator.destinations[1]);
    llvm::Type *chosen_type = llvmType(artifact_.context, terminator.destinations[0].type);
    llvm::Type *status_type = llvmType(artifact_.context, terminator.destinations[1].type);
    if (chosen == nullptr || status_storage == nullptr || chosen_type != i64 ||
        status_type == nullptr || !status_type->isIntegerTy()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "typed Select requires uint64 chosen and integer status storage");
    }
    relocation_values.emplace_back(terminator.destinations[0], chosen);
    relocation_values.emplace_back(terminator.destinations[1], status_storage);
    llvm::FunctionCallee provider = artifact_.module->getOrInsertFunction(
        runtime::channelabi::selectProviderSymbolV2,
        llvm::FunctionType::get(i32, {pointer, i64, pointer, i8}, false));
    auto *provider_function = llvm::cast<llvm::Function>(provider.getCallee());
    provider_function->addFnAttr(llvm::Attribute::NoUnwind);
    ++artifact_.lowering_audit.runtime_declarations;
    std::vector<llvm::Value *> call_arguments{
        cases, llvm::ConstantInt::get(i64, terminator.select_cases.size()), chosen,
        llvm::ConstantInt::get(i8, terminator.select_has_default ? 1 : 0)};
    const StackMapSitePlan *stack_map_site = nullptr;
    if (gc_metadata_ != nullptr) {
      for (const StackMapSitePlan &site : gc_metadata_->sites) {
        if (site.block == current_block_ && site.operation == mir::core::RuntimeOp::ChannelSelect) {
          if (stack_map_site != nullptr) {
            return failure(BackendErrorCode::InvalidGCMetadata,
                           "ChannelSelect block owns more than one stack-map site");
          }
          stack_map_site = &site;
        }
      }
    }
    llvm::Value *call = nullptr;
    if (stack_map_site == nullptr) {
      call = builder_.CreateCall(provider, call_arguments);
    } else {
      // Poll every potentially parking select through the nonparking wire ABI
      // first. Only a genuine readiness miss reaches the statepoint/parking
      // provider. This is independent of case count and keeps the exact same
      // wire case array for both paths. Default selects retain their already
      // versioned semantic statepoint until semantic-site elision is available.
      llvm::Value *ready_status = llvm::ConstantInt::get(
          i32, static_cast<std::int32_t>(runtime::channelabi::StatusV1::WouldBlock));
      if (!terminator.select_has_default) {
        llvm::FunctionCallee try_provider = artifact_.module->getOrInsertFunction(
            runtime::channelabi::trySelectProviderSymbolV3,
            llvm::FunctionType::get(i32, {pointer, i64, pointer}, false));
        auto *try_function = llvm::cast<llvm::Function>(try_provider.getCallee());
        try_function->addFnAttr(llvm::Attribute::NoUnwind);
        ++artifact_.lowering_audit.runtime_declarations;
        ready_status = builder_.CreateCall(
            try_provider,
            {cases, llvm::ConstantInt::get(i64, terminator.select_cases.size()), chosen},
            "channel.select.try.status");
      }
      {
        llvm::Function *function = builder_.GetInsertBlock()->getParent();
        llvm::BasicBlock *ready =
            llvm::BasicBlock::Create(artifact_.context, "channel.select.ready", function);
        llvm::BasicBlock *slow =
            llvm::BasicBlock::Create(artifact_.context, "channel.select.park", function);
        llvm::BasicBlock *continued =
            llvm::BasicBlock::Create(artifact_.context, "channel.select.continue", function);
        if (terminator.select_has_default) {
          // A default select cannot park, but the pre-lowering semantic
          // stack-map contract still owns this safepoint. Keep its existing
          // v2 call until semantic-site elision is versioned independently.
          builder_.CreateBr(slow);
        } else {
          builder_.CreateCondBr(
              builder_.CreateICmpEQ(
                  ready_status,
                  llvm::ConstantInt::get(
                      i32, static_cast<std::int32_t>(runtime::channelabi::StatusV1::WouldBlock))),
              slow, ready);
        }

        builder_.SetInsertPoint(slow);
        if (lazy_channel_language_frame_) {
          if (auto entered = ensureLanguageFrameEntered(); !entered)
            return entered;
        }
        function_->setGC("statepoint-example");
        function_->addFnAttr("frame-pointer", "all");
        llvm::Type *gc_pointer = llvm::PointerType::get(artifact_.context, 1);
        std::vector<llvm::Value *> gc_arguments;
        gc_arguments.reserve(stack_map_site->location_locals.size());
        for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
          const mir::core::LocalID local_id = stack_map_site->location_locals[index];
          const mir::core::LocalDecl *local = source_.local(local_id);
          llvm::Type *root_type = nullptr;
          llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
          if (local == nullptr ||
              (local->pointer_shape != mir::core::PointerShape::Managed &&
               local->pointer_shape != mir::core::PointerShape::Aggregate) ||
              storage == nullptr) {
            return failure(BackendErrorCode::InvalidGCMetadata,
                           "ChannelSelect semantic root is not a managed pointer projection");
          }
          llvm::Value *root =
              builder_.CreateLoad(root_type, storage, local->name + ".channel.root");
          gc_arguments.push_back(
              builder_.CreateAddrSpaceCast(root, gc_pointer, "channel.select.gc.root"));
        }
        llvm::CallInst *statepoint = builder_.CreateGCStatepointCall(
            stack_map_site->patchpoint_id, 0, provider, 0, call_arguments, std::nullopt,
            std::nullopt, gc_arguments, "channel.select.statepoint");
        llvm::CallInst *slow_status =
            builder_.CreateGCResult(statepoint, i32, "channel.select.status");
        for (std::size_t index = 0; index < stack_map_site->location_locals.size(); ++index) {
          llvm::Type *root_type = nullptr;
          llvm::Value *storage = gcRootStorage(*stack_map_site, index, root_type);
          llvm::Value *relocated = builder_.CreateGCRelocate(statepoint, static_cast<int>(index),
                                                             static_cast<int>(index), gc_pointer,
                                                             "channel.select.relocated.root.gc");
          if (storage == nullptr) {
            return failure(BackendErrorCode::InvalidGCMetadata,
                           "ChannelSelect managed root lost its pointer storage");
          }
          llvm::StoreInst *published = builder_.CreateStore(
              builder_.CreateAddrSpaceCast(relocated, root_type, "channel.select.relocated.root"),
              storage);
          published->setVolatile(true);
        }
        ++artifact_.lowering_audit.stack_map_intrinsics;
        llvm::BasicBlock *slow_completed = builder_.GetInsertBlock();
        builder_.CreateBr(continued);
        builder_.SetInsertPoint(ready);
        builder_.CreateBr(continued);
        builder_.SetInsertPoint(continued);
        llvm::PHINode *merged_status = builder_.CreatePHI(i32, 2, "channel.select.merged.status");
        merged_status->addIncoming(ready_status, ready);
        merged_status->addIncoming(slow_status, slow_completed);
        call = merged_status;
        // Select case/result addresses denote this function's own stack
        // slots, not managed-heap roots. Re-materialize them from the moved
        // frame after the statepoint instead of feeding them to gc.relocate:
        // a Direct RBP stack-map value does not identify the continuation
        // register that a copying stack would otherwise need to patch.
        for (const auto &[place, value] : relocation_values) {
          static_cast<void>(value);
          if (place.kind != mir::core::PlaceKind::Local || !place.projections.empty() ||
              !place.local.isValid() || place.local.value() > relocated_locals_.size()) {
            return failure(BackendErrorCode::UnsupportedMIR,
                           "ChannelSelect statepoint requires direct local case storage");
          }
          llvm::AllocaInst *rematerialized = localPointer(place.local);
          if (rematerialized == nullptr)
            return failure(BackendErrorCode::UnsupportedMIR,
                           "ChannelSelect local storage could not be rematerialized");
          relocated_locals_[place.local.value() - 1U] = rematerialized;
          if (place.local == terminator.destinations[0].local)
            chosen = rematerialized;
          if (place.local == terminator.destinations[1].local)
            status_storage = rematerialized;
        }
      }
    }
    llvm::Value *stored_status =
        status_type == call->getType()
            ? static_cast<llvm::Value *>(call)
            : builder_.CreateIntCast(call, status_type, true, "channel.select.status.value");
    builder_.CreateStore(stored_status, status_storage);

    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *dispatch =
        llvm::BasicBlock::Create(artifact_.context, "channel.select.dispatch", function);
    llvm::BasicBlock *non_success =
        llvm::BasicBlock::Create(artifact_.context, "channel.select.status", function);
    llvm::BasicBlock *prepare_panic = nullptr;
    llvm::BasicBlock *panic_target = edgeTarget(*panic_edge);
    if (lazy_channel_language_frame_) {
      prepare_panic =
          llvm::BasicBlock::Create(artifact_.context, "channel.select.lazy.frame.panic", function);
      panic_target = prepare_panic;
    }
    builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(i32, 0)), dispatch,
                          non_success);
    builder_.SetInsertPoint(dispatch);
    llvm::Value *selected = builder_.CreateLoad(i64, chosen, "channel.select.chosen");
    llvm::SwitchInst *switch_case =
        builder_.CreateSwitch(selected, panic_target, case_edges.size());
    for (std::size_t index = 0; index < case_edges.size(); ++index) {
      switch_case->addCase(llvm::ConstantInt::get(llvm::cast<llvm::IntegerType>(i64), index),
                           edgeTarget(*case_edges[index]));
    }
    builder_.SetInsertPoint(non_success);
    if (default_edge != nullptr) {
      builder_.CreateCondBr(
          builder_.CreateICmpEQ(
              call, llvm::ConstantInt::get(
                        i32, static_cast<std::int32_t>(runtime::channelabi::StatusV1::WouldBlock))),
          edgeTarget(*default_edge), panic_target);
    } else {
      builder_.CreateBr(panic_target);
    }
    if (prepare_panic != nullptr) {
      builder_.SetInsertPoint(prepare_panic);
      if (auto entered = ensureLanguageFrameEntered(); !entered)
        return entered;
      builder_.CreateBr(edgeTarget(*panic_edge));
    }
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerRuntime(const mir::core::Terminator &terminator) {
    if (terminator.runtime_op == mir::core::RuntimeOp::Allocate) {
      return !terminator.destinations.empty() &&
                     terminator.destinations.front().type.shape == mir::core::TypeShape::Pointer
                 ? lowerAllocateObject(terminator)
                 : lowerAllocateSlice(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::InterfaceBox) {
      return lowerInterfaceBox(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::RegisterDefer) {
      return lowerRegisterDefer(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::RunDefers) {
      return lowerRunDefers(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::Recover) {
      return lowerRecover(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::TypedCopy) {
      return lowerTypedCopy(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapMake ||
        terminator.runtime_op == mir::core::RuntimeOp::MapMakeManaged ||
        terminator.runtime_op == mir::core::RuntimeOp::MapMakeManagedHint) {
      return lowerMapMake(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapLookup) {
      return lowerMapLookup(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapInsert) {
      return lowerMapInsert(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapLength) {
      return lowerMapLength(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapDelete) {
      return lowerMapDelete(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapClear) {
      return lowerMapClear(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::MapRangeNext) {
      return lowerMapRangeNext(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::SliceClear) {
      return lowerSliceClear(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::SliceCopy) {
      return lowerSliceCopy(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelMake ||
        terminator.runtime_op == mir::core::RuntimeOp::ChannelMakeManaged) {
      return lowerChannelMake(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelLength ||
        terminator.runtime_op == mir::core::RuntimeOp::ChannelCapacity) {
      return lowerChannelMeasure(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelSend) {
      return lowerChannelSend(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelReceive) {
      return lowerChannelReceive(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelClose) {
      return lowerChannelClose(terminator);
    }
    if (terminator.runtime_op == mir::core::RuntimeOp::ChannelSelect) {
      return lowerChannelSelect(terminator);
    }
    if (!terminator.destinations.empty()) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "Book 5 runtime declaration lowering requires result adapter in Book 6");
    }
    std::vector<llvm::Value *> arguments;
    for (const mir::core::Operand &argument : terminator.arguments) {
      llvm::Value *lowered = operand(argument);
      if (lowered == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "runtime operation contains an unsupported argument");
      }
      arguments.push_back(lowered);
    }
    const RuntimeDeclaration &declaration = RuntimeRegistry::declaration(terminator.runtime_op);
    if (!declaration.uses_frame_pointer || arguments.size() != declaration.parameter_count ||
        std::any_of(arguments.begin(), arguments.end(), [](const llvm::Value *argument) {
          return !argument->getType()->isPointerTy();
        })) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "runtime operation ABI v0 requires one pointer to an operation frame");
    }
    llvm::CallInst *call = builder_.CreateCall(runtimeFunction(terminator), arguments);
    if (!declaration.returns_status) {
      if (terminator.edges.empty()) {
        builder_.CreateUnreachable();
      } else {
        builder_.CreateBr(edgeTarget(terminator.edges.front()));
      }
      return BackendStatus::success(std::monostate{});
    }
    const auto is_case_operation = terminator.runtime_op == mir::core::RuntimeOp::Select ||
                                   terminator.runtime_op == mir::core::RuntimeOp::RangeNext;
    if (is_case_operation) {
      const mir::core::Edge *default_edge = nullptr;
      for (const mir::core::Edge &edge : terminator.edges) {
        if (edge.kind == mir::core::EdgeKind::Default || edge.kind == mir::core::EdgeKind::Panic) {
          default_edge = &edge;
          break;
        }
      }
      if (default_edge == nullptr && !terminator.edges.empty()) {
        default_edge = &terminator.edges.back();
      }
      if (default_edge == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR, "case runtime operation has no successor");
      }
      llvm::SwitchInst *dispatch =
          builder_.CreateSwitch(call, edgeTarget(*default_edge), terminator.edges.size());
      for (const mir::core::Edge &edge : terminator.edges) {
        if (&edge != default_edge && edge.kind == mir::core::EdgeKind::Case) {
          dispatch->addCase(
              llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), edge.case_index),
              edgeTarget(edge));
        }
      }
      return BackendStatus::success(std::monostate{});
    }
    const mir::core::Edge *normal = nullptr;
    const mir::core::Edge *panic = nullptr;
    for (const mir::core::Edge &edge : terminator.edges) {
      if (edge.kind == mir::core::EdgeKind::Panic || edge.kind == mir::core::EdgeKind::Cleanup) {
        panic = &edge;
      } else if (normal == nullptr) {
        normal = &edge;
      }
    }
    if (normal != nullptr && panic != nullptr) {
      builder_.CreateCondBr(builder_.CreateICmpEQ(call, llvm::ConstantInt::get(call->getType(), 0)),
                            edgeTarget(*normal), edgeTarget(*panic));
    } else if (!terminator.edges.empty()) {
      builder_.CreateBr(edgeTarget(terminator.edges.front()));
    } else {
      builder_.CreateUnreachable();
    }
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerCall(const mir::core::Terminator &terminator) {
    if (terminator.effects.contains(mir::core::Effect::MayPanic)) {
      return failure(BackendErrorCode::UnsupportedMIR,
                     "direct call panic edges require the Book 6 panic adapter");
    }
    std::vector<llvm::Value *> arguments;
    std::vector<llvm::Type *> parameter_types;
    for (const mir::core::Operand &argument : terminator.arguments) {
      llvm::Value *lowered = operand(argument);
      llvm::Type *type = llvmType(artifact_.context, argument.type);
      if (lowered == nullptr || type == nullptr || type->isVoidTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "direct call contains an unsupported argument");
      }
      arguments.push_back(lowered);
      parameter_types.push_back(type);
    }
    std::vector<llvm::Type *> result_types;
    for (const mir::core::Place &destination : terminator.destinations) {
      llvm::Type *type = llvmType(artifact_.context, destination.type);
      if (type == nullptr || type->isVoidTy()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "direct call contains an unsupported result");
      }
      result_types.push_back(type);
    }
    llvm::Type *result_type = llvm::Type::getVoidTy(artifact_.context);
    if (result_types.size() == 1) {
      result_type = result_types.front();
    } else if (result_types.size() > 1) {
      result_type = llvm::StructType::get(artifact_.context, result_types);
    }
    llvm::FunctionCallee callee = artifact_.module->getOrInsertFunction(
        mangleBody(terminator.callee),
        llvm::FunctionType::get(result_type, parameter_types, false));
    // The Runtime passes DeferInvocation only to the deferred function's top
    // level closure adapter.  Clear it across an ordinary language call so a
    // nested helper (including recursive calls) observes recover() == nil.
    llvm::GlobalVariable *invocation_slot = deferInvocationSlot();
    llvm::Type *pointer = llvm::PointerType::get(artifact_.context, 0);
    llvm::Value *previous_invocation =
        builder_.CreateLoad(pointer, invocation_slot, "call.previous.defer.invocation");
    builder_.CreateStore(llvm::ConstantPointerNull::get(llvm::cast<llvm::PointerType>(pointer)),
                         invocation_slot);
    llvm::CallInst *call = builder_.CreateCall(callee, arguments);
    builder_.CreateStore(previous_invocation, invocation_slot);
    for (std::size_t index = 0; index < terminator.destinations.size(); ++index) {
      const mir::core::Place &destination = terminator.destinations[index];
      if (destination.kind == mir::core::PlaceKind::Discard) {
        continue;
      }
      if (!destination.projections.empty()) {
        return failure(BackendErrorCode::UnsupportedMIR,
                       "direct call result adapter does not support projected places");
      }
      llvm::AllocaInst *storage = localPointer(destination.local);
      if (storage == nullptr) {
        return failure(BackendErrorCode::UnsupportedMIR, "direct call result has no local storage");
      }
      llvm::Value *result = terminator.destinations.size() == 1
                                ? static_cast<llvm::Value *>(call)
                                : builder_.CreateExtractValue(call, index, "call.result");
      builder_.CreateStore(result, storage);
    }
    const auto normal = std::find_if(
        terminator.edges.begin(), terminator.edges.end(),
        [](const mir::core::Edge &edge) { return edge.kind == mir::core::EdgeKind::Normal; });
    if (normal == terminator.edges.end()) {
      return failure(BackendErrorCode::UnsupportedMIR, "direct call has no normal successor");
    }
    if (source_.language_frame_managed)
      return emitLanguageFrameCheckpoint(edgeTarget(*normal));
    builder_.CreateBr(edgeTarget(*normal));
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerTerminator(const mir::core::Terminator &terminator) {
    switch (terminator.kind) {
    case mir::core::TerminatorKind::Goto:
      builder_.CreateBr(edgeTarget(terminator.edges.front()));
      return BackendStatus::success(std::monostate{});
    case mir::core::TerminatorKind::SwitchInt: {
      llvm::Value *condition = operand(terminator.condition);
      if (condition == nullptr || terminator.edges.empty()) {
        return failure(BackendErrorCode::UnsupportedMIR, "invalid MIR switch lowering input");
      }
      llvm::SwitchInst *dispatch = builder_.CreateSwitch(
          condition, edgeTarget(terminator.edges.back()), terminator.switch_values.size());
      for (std::size_t index = 0; index < terminator.switch_values.size(); ++index) {
        dispatch->addCase(
            llvm::ConstantInt::get(llvm::cast<llvm::IntegerType>(condition->getType()),
                                   terminator.switch_values[index]),
            edgeTarget(terminator.edges[index]));
      }
      if (terminator.first_switch_case_likely && terminator.switch_values.size() == 1U &&
          terminator.edges.size() == 2U) {
        // Switch metadata orders the default edge before explicit cases.
        const std::array<std::uint32_t, 2> weights = {1U, 64U};
        dispatch->setMetadata(llvm::LLVMContext::MD_prof,
                              llvm::MDBuilder(artifact_.context).createBranchWeights(weights));
      }
      return BackendStatus::success(std::monostate{});
    }
    case mir::core::TerminatorKind::Return: {
      if (!stack_map_placements_.empty()) {
        if (auto destroyed = emitStackMapDestruction(); !destroyed)
          return destroyed;
      }
      if (source_.language_frame_managed) {
        if (auto left = emitLazyLanguageFrameLeave(); !left)
          return left;
      }
      if (terminator.arguments.empty()) {
        builder_.CreateRetVoid();
      } else if (terminator.arguments.size() == 1) {
        llvm::Value *result = operand(terminator.arguments[0]);
        if (result == nullptr) {
          return failure(BackendErrorCode::UnsupportedMIR,
                         "return operand is not supported by backend");
        }
        builder_.CreateRet(result);
      } else {
        llvm::Value *aggregate = llvm::UndefValue::get(result_type_);
        for (std::size_t index = 0; index < terminator.arguments.size(); ++index) {
          llvm::Value *result = operand(terminator.arguments[index]);
          if (result == nullptr) {
            return failure(BackendErrorCode::UnsupportedMIR,
                           "multi-return operand is not supported by backend");
          }
          aggregate = builder_.CreateInsertValue(aggregate, result, index);
        }
        builder_.CreateRet(aggregate);
      }
      return BackendStatus::success(std::monostate{});
    }
    case mir::core::TerminatorKind::Runtime:
      return lowerRuntime(terminator);
    case mir::core::TerminatorKind::Panic: {
      if (!stack_map_placements_.empty()) {
        if (auto destroyed = emitStackMapDestruction(); !destroyed)
          return destroyed;
      }
      return lowerPanic(terminator);
    }
    case mir::core::TerminatorKind::Unreachable:
      builder_.CreateUnreachable();
      return BackendStatus::success(std::monostate{});
    case mir::core::TerminatorKind::Call:
      return lowerCall(terminator);
    }
    return failure(BackendErrorCode::UnsupportedMIR, "unknown MIR terminator kind");
  }

  BackendStatus emitStackMaps(mir::core::BasicBlockID block) {
    if (gc_metadata_ == nullptr) {
      return BackendStatus::success(std::monostate{});
    }
    for (const StackMapSitePlan &site : gc_metadata_->sites) {
      if (site.block != block) {
        continue;
      }
      if (site.operation == mir::core::RuntimeOp::ChannelSend ||
          site.operation == mir::core::RuntimeOp::ChannelReceive ||
          site.operation == mir::core::RuntimeOp::ChannelSelect) {
        continue;
      }
      std::vector<llvm::Value *> arguments;
      arguments.reserve(site.location_locals.size() + 2);
      arguments.push_back(
          llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), site.patchpoint_id));
      arguments.push_back(llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), 0));
      for (std::size_t index = 0; index < site.location_locals.size(); ++index) {
        const mir::core::LocalID local_id = site.location_locals[index];
        const mir::core::LocalDecl *local = source_.local(local_id);
        llvm::Type *root_type = nullptr;
        llvm::Value *storage = gcRootStorage(site, index, root_type);
        if (local == nullptr || storage == nullptr) {
          return failure(BackendErrorCode::InvalidGCMetadata,
                         "GC stack-map location is not a lowered pointer projection");
        }
        arguments.push_back(builder_.CreateLoad(root_type, storage, local->name + ".stackmap"));
      }
      llvm::Function *intrinsic = llvm::Intrinsic::getOrInsertDeclaration(
          artifact_.module.get(), llvm::Intrinsic::experimental_stackmap);
      llvm::CallInst *marker = builder_.CreateCall(intrinsic, arguments);
      // Patchpoint IDs are stable identities shared with the semantic stack-map
      // section.  CFG simplification may otherwise tail-duplicate a marker and
      // create two physical records with the same ID, which must fail closed at
      // module registration time.
      marker->setCannotDuplicate();
      ++artifact_.lowering_audit.stack_map_intrinsics;
    }
    return BackendStatus::success(std::monostate{});
  }

  BackendStatus lowerBlock(const mir::core::BasicBlock &block) {
    current_block_ = block.id;
    builder_.SetInsertPoint(blocks_[block.id.value() - 1U]);
    if (debug_subprogram_) {
      builder_.SetCurrentDebugLocation(
          llvm::DILocation::get(artifact_.context, block.id.value(), 1, debug_subprogram_));
    }
    for (const mir::core::Statement &statement : block.statements) {
      if (auto status = lowerStatement(statement); !status) {
        return status;
      }
    }
    if (auto status = emitStackMaps(block.id); !status) {
      return status;
    }
    return lowerTerminator(block.terminator);
  }

  void createEntryWrapper() {
    if (!artifact_.options.emit_entry_wrapper) {
      return;
    }
    const bool entry_required = source_.package_body
                                    ? source_.user_main
                                    : source_.stable_name.find("main") != std::string::npos;
    if (!entry_required || !parameter_locals_.empty()) {
      return;
    }
    llvm::FunctionType *type =
        llvm::FunctionType::get(llvm::Type::getInt32Ty(artifact_.context), false);
    llvm::Function *entry =
        llvm::Function::Create(type, llvm::GlobalValue::ExternalLinkage, "main", *artifact_.module);
    llvm::BasicBlock *body = llvm::BasicBlock::Create(artifact_.context, "entry", entry);
    builder_.SetInsertPoint(body);
    llvm::FunctionType *initializer_type =
        llvm::FunctionType::get(llvm::Type::getVoidTy(artifact_.context), false);
    for (const std::string &initializer : artifact_.options.entry_initializers) {
      llvm::FunctionCallee callee =
          artifact_.module->getOrInsertFunction(mangleBody(initializer), initializer_type);
      builder_.CreateCall(callee);
    }
    llvm::CallInst *result = builder_.CreateCall(function_);
    if (result_type_->isVoidTy()) {
      builder_.CreateRet(llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), 0));
    } else if (result_type_->isIntegerTy()) {
      llvm::Value *code =
          result_type_->getIntegerBitWidth() == 32 ? static_cast<llvm::Value *>(result)
          : result_type_->getIntegerBitWidth() < 32
              ? static_cast<llvm::Value *>(
                    builder_.CreateZExt(result, llvm::Type::getInt32Ty(artifact_.context)))
              : static_cast<llvm::Value *>(
                    builder_.CreateTrunc(result, llvm::Type::getInt32Ty(artifact_.context)));
      builder_.CreateRet(code);
    } else {
      builder_.CreateRet(llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), 0));
    }
  }
};

BackendStatus emitFile(ProductionArtifact::Impl &artifact, const std::string &path,
                       llvm::CodeGenFileType file_type, BackendErrorCode error_code) {
  if (path.empty()) {
    return failure(error_code, "output path is empty");
  }
  int descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code create_error =
      llvm::sys::fs::createUniqueFile(path + ".tmp-%%%%%%", descriptor, temporary);
  if (create_error) {
    return failure(error_code, "cannot create temporary output beside '" + path +
                                   "': " + create_error.message());
  }
  {
    llvm::ToolOutputFile output(temporary, descriptor);
    llvm::legacy::PassManager passes;
    if (artifact.machine->addPassesToEmitFile(passes, output.os(), nullptr, file_type,
                                              /*DisableVerify=*/false)) {
      return failure(error_code,
                     "target cannot emit requested file for " + artifact.target_info.triple);
    }
    passes.run(*artifact.module);
    output.os().flush();
    if (output.os().has_error()) {
      return failure(error_code, "failed while writing temporary output for '" + path + "'");
    }
    output.keep();
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, path);
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure(error_code, "cannot publish output '" + path + "': " + rename_error.message());
  }
  return BackendStatus::success(std::monostate{});
}

} // namespace

ProductionArtifact::ProductionArtifact(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
ProductionArtifact::ProductionArtifact(ProductionArtifact &&) noexcept = default;
ProductionArtifact &ProductionArtifact::operator=(ProductionArtifact &&) noexcept = default;
ProductionArtifact::~ProductionArtifact() = default;

BackendStatus ProductionArtifact::verify() const {
  std::string message;
  llvm::raw_string_ostream stream(message);
  if (llvm::verifyModule(*impl_->module, &stream)) {
    stream.flush();
    return failure(BackendErrorCode::LLVMVerificationFailed,
                   "LLVM verifier rejected production module: " + message);
  }
  return BackendStatus::success(std::monostate{});
}

BackendStatus ProductionArtifact::optimize() {
  if (impl_->optimized) {
    return verify();
  }
  if (auto status = verify(); !status) {
    return status;
  }
  llvm::LoopAnalysisManager loops;
  llvm::FunctionAnalysisManager functions;
  llvm::CGSCCAnalysisManager cgscc;
  llvm::ModuleAnalysisManager modules;
  llvm::PassBuilder builder(impl_->machine.get());
  builder.registerModuleAnalyses(modules);
  builder.registerCGSCCAnalyses(cgscc);
  builder.registerFunctionAnalyses(functions);
  builder.registerLoopAnalyses(loops);
  builder.crossRegisterProxies(loops, functions, cgscc, modules);
  const llvm::OptimizationLevel level = optimizationLevel(impl_->options.optimization);
  llvm::ModulePassManager pipeline = level == llvm::OptimizationLevel::O0
                                         ? builder.buildO0DefaultPipeline(level)
                                         : builder.buildPerModuleDefaultPipeline(level);
  pipeline.run(*impl_->module, modules);
  impl_->optimized = true;
  return verify();
}

BackendStatus ProductionArtifact::emitObject(const std::string &path) {
  if (auto status = optimize(); !status) {
    return status;
  }
  return emitFile(*impl_, path, llvm::CodeGenFileType::ObjectFile,
                  BackendErrorCode::ObjectEmissionFailed);
}

BackendStatus ProductionArtifact::emitAssembly(const std::string &path) {
  if (auto status = optimize(); !status) {
    return status;
  }
  return emitFile(*impl_, path, llvm::CodeGenFileType::AssemblyFile,
                  BackendErrorCode::AssemblyEmissionFailed);
}

void ProductionArtifact::printLLVM(std::ostream &stream) const {
  llvm::raw_os_ostream llvm_stream(stream);
  impl_->module->print(llvm_stream, nullptr);
  llvm_stream.flush();
}

const TargetInfo &ProductionArtifact::targetInfo() const noexcept { return impl_->target_info; }

const CallSignature &ProductionArtifact::callSignature() const noexcept { return impl_->signature; }

const LoweringAudit &ProductionArtifact::audit() const noexcept { return impl_->lowering_audit; }

std::uint64_t ProductionArtifact::sourceSemanticHash() const noexcept {
  return impl_->semantic_hash;
}

std::string ProductionBackend::nativeSymbol(std::string_view stable_name) {
  return mangleBody(stable_name);
}

BackendResult<ProductionArtifact> ProductionBackend::generate(const mir::core::Body &body,
                                                              BackendOptions options) {
  return generateImpl(body, nullptr, std::move(options));
}

BackendResult<ProductionArtifact>
ProductionBackend::generate(const mir::core::Body &body, const mir::core::LivenessResult &liveness,
                            BackendOptions options) {
  return generateImpl(body, &liveness, std::move(options));
}

BackendResult<ProductionArtifact> ProductionBackend::generate(ArrayRef<mir::core::Body> bodies,
                                                              BackendOptions options) {
  if (bodies.empty()) {
    if (options.emit_entry_wrapper || !options.entry_initializers.empty()) {
      return failureResult<ProductionArtifact>(
          BackendErrorCode::InvalidMIR,
          "an executable or initializer-bearing package requires MIR bodies");
    }
    auto machine =
        createMachine(options.target_triple, options.optimization, options.position_independent);
    if (!machine) {
      return BackendResult<ProductionArtifact>::failure(machine.error());
    }
    MachineResult target = std::move(machine).value();
    options.target_triple = target.info.triple;
    auto implementation = std::make_unique<ProductionArtifact::Impl>(
        std::move(options), std::move(target.info), std::move(target.machine));
    implementation->module->setModuleIdentifier("lions.declarations-only");
    implementation->module->setSourceFileName("lions-stdlib-declarations.go");
    implementation->module->setTargetTriple(llvm::Triple(implementation->target_info.triple));
    implementation->module->setDataLayout(implementation->machine->createDataLayout());
    implementation->semantic_hash = 1469598103934665603ULL;
    if (auto status = installDescriptorSectionV1(*implementation); !status) {
      return BackendResult<ProductionArtifact>::failure(status.error());
    }
    ProductionArtifact artifact(std::move(implementation));
    if (auto status = artifact.verify(); !status) {
      return BackendResult<ProductionArtifact>::failure(status.error());
    }
    return BackendResult<ProductionArtifact>::success(std::move(artifact));
  }
  for (const mir::core::Body &body : bodies) {
    const auto verified = mir::core::Verifier::verify(body);
    if (!verified) {
      return failureResult<ProductionArtifact>(
          BackendErrorCode::InvalidMIR,
          "MIR verification failed before package LLVM lowering: " + verified.error().message);
    }
  }
  auto machine =
      createMachine(options.target_triple, options.optimization, options.position_independent);
  if (!machine) {
    return BackendResult<ProductionArtifact>::failure(machine.error());
  }
  MachineResult target = std::move(machine).value();
  options.target_triple = target.info.triple;
  auto implementation = std::make_unique<ProductionArtifact::Impl>(
      std::move(options), std::move(target.info), std::move(target.machine));
  std::vector<SemanticStackMapArtifact> body_metadata;
  body_metadata.reserve(bodies.size());
  for (const mir::core::Body &body : bodies) {
    auto liveness = mir::core::LivenessAnalysis::run(body, mir::core::CfgAnalysis::run(body));
    if (!liveness) {
      return failureResult<ProductionArtifact>(
          BackendErrorCode::InvalidGCMetadata,
          "liveness analysis failed before package LLVM lowering: " + liveness.error().message);
    }
    auto metadata = GCMetadataProducer::build(body, liveness.value());
    if (!metadata) {
      return failureResult<ProductionArtifact>(
          BackendErrorCode::InvalidGCMetadata,
          "GC metadata validation failed before package LLVM lowering: " +
              metadata.error().message);
    }
    body_metadata.push_back(std::move(metadata).value());
  }
  auto merged_metadata = GCMetadataProducer::merge(body_metadata);
  if (!merged_metadata) {
    return failureResult<ProductionArtifact>(
        BackendErrorCode::InvalidGCMetadata,
        "GC metadata merge failed before package LLVM lowering: " +
            merged_metadata.error().message);
  }
  implementation->gc_metadata = std::move(merged_metadata).value();
  std::uint64_t aggregate_hash = 1469598103934665603ULL;
  for (std::size_t index = 0; index < bodies.size(); ++index) {
    const mir::core::Body &body = bodies[index];
    aggregate_hash ^= mir::core::semanticHash(body);
    aggregate_hash *= 1099511628211ULL;
    if (auto status = BodyLowering(body, *implementation, &body_metadata[index]).run(); !status) {
      return BackendResult<ProductionArtifact>::failure(status.error());
    }
  }
  if (auto status = installGlobalRootSection(*implementation, bodies); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  if (auto status = installSemanticStackMapSection(*implementation, &*implementation->gc_metadata);
      !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  if (auto status = installDescriptorSectionV1(*implementation); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  implementation->semantic_hash = aggregate_hash;
  ProductionArtifact artifact(std::move(implementation));
  if (auto status = artifact.verify(); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  return BackendResult<ProductionArtifact>::success(std::move(artifact));
}

BackendResult<ProductionArtifact>
ProductionBackend::generateImpl(const mir::core::Body &body,
                                const mir::core::LivenessResult *liveness, BackendOptions options) {
  const auto verified = mir::core::Verifier::verify(body);
  if (!verified) {
    return failureResult<ProductionArtifact>(
        BackendErrorCode::InvalidMIR,
        "MIR verification failed before production LLVM lowering: " + verified.error().message);
  }
  auto machine =
      createMachine(options.target_triple, options.optimization, options.position_independent);
  if (!machine) {
    return BackendResult<ProductionArtifact>::failure(machine.error());
  }
  MachineResult target = std::move(machine).value();
  options.target_triple = target.info.triple;
  auto implementation = std::make_unique<ProductionArtifact::Impl>(
      std::move(options), std::move(target.info), std::move(target.machine));
  implementation->semantic_hash = mir::core::semanticHash(body);
  if (liveness != nullptr) {
    auto metadata = GCMetadataProducer::build(body, *liveness);
    if (!metadata) {
      return failureResult<ProductionArtifact>(
          BackendErrorCode::InvalidGCMetadata,
          "GC metadata validation failed before LLVM lowering: " + metadata.error().message);
    }
    implementation->gc_metadata = std::move(metadata).value();
  }
  const SemanticStackMapArtifact *metadata =
      implementation->gc_metadata.has_value() ? &*implementation->gc_metadata : nullptr;
  if (auto status = BodyLowering(body, *implementation, metadata).run(); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  if (auto status = installSemanticStackMapSection(*implementation, metadata); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  if (auto status = installDescriptorSectionV1(*implementation); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  ProductionArtifact artifact(std::move(implementation));
  if (auto status = artifact.verify(); !status) {
    return BackendResult<ProductionArtifact>::failure(status.error());
  }
  return BackendResult<ProductionArtifact>::success(std::move(artifact));
}

} // namespace lions::codegen::production
