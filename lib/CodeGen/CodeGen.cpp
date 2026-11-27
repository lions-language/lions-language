// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/CodeGen/CodeGen.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_os_ostream.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"

#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::codegen {
namespace {

llvm::OptimizationLevel llvmOptimizationLevel(OptimizationLevel level) {
  switch (level) {
  case OptimizationLevel::O0:
    return llvm::OptimizationLevel::O0;
  case OptimizationLevel::O1:
    return llvm::OptimizationLevel::O1;
  case OptimizationLevel::O2:
    return llvm::OptimizationLevel::O2;
  case OptimizationLevel::O3:
    return llvm::OptimizationLevel::O3;
  case OptimizationLevel::Os:
    return llvm::OptimizationLevel::O2;
  case OptimizationLevel::Oz:
    return llvm::OptimizationLevel::O2;
  }
  return llvm::OptimizationLevel::O0;
}

llvm::CodeGenOptLevel codeGenOptimizationLevel(OptimizationLevel level) {
  switch (level) {
  case OptimizationLevel::O0:
    return llvm::CodeGenOptLevel::None;
  case OptimizationLevel::O1:
    return llvm::CodeGenOptLevel::Less;
  case OptimizationLevel::O2:
  case OptimizationLevel::Os:
  case OptimizationLevel::Oz:
    return llvm::CodeGenOptLevel::Default;
  case OptimizationLevel::O3:
    return llvm::CodeGenOptLevel::Aggressive;
  }
  return llvm::CodeGenOptLevel::None;
}

llvm::Type *llvmType(llvm::LLVMContext &context, mir::TypeKind type) {
  switch (type) {
  case mir::TypeKind::Void:
    return llvm::Type::getVoidTy(context);
  case mir::TypeKind::Int:
    return llvm::Type::getInt64Ty(context);
  case mir::TypeKind::Bool:
    return llvm::Type::getInt1Ty(context);
  case mir::TypeKind::Error:
  case mir::TypeKind::Function:
    return nullptr;
  }
  return nullptr;
}

std::string symbolName(std::string_view package, std::string_view function) {
  return "lions." + std::string(package) + "." + std::string(function);
}

CodeGenStatus failure(CodeGenErrorCode code, std::string message) {
  return CodeGenStatus::failure(CodeGenError{code, std::move(message)});
}

} // namespace

class Artifact::Impl final {
public:
  Impl(CodeGenOptions artifact_options, std::unique_ptr<llvm::TargetMachine> artifact_target)
      : options(std::move(artifact_options)), target(std::move(artifact_target)),
        module(std::make_unique<llvm::Module>("lions", context)) {}

  CodeGenOptions options;
  llvm::LLVMContext context;
  std::unique_ptr<llvm::TargetMachine> target;
  std::unique_ptr<llvm::Module> module;
  bool optimized = false;
};

namespace {

class ModuleLowering final {
private:
  const mir::Module &source_;
  Artifact::Impl &artifact_;
  llvm::IRBuilder<> builder_;
  std::unordered_map<std::uint32_t, llvm::Function *> functions_;
  std::unordered_map<std::uint32_t, llvm::Value *> values_;

public:
  ModuleLowering(const mir::Module &source, Artifact::Impl &artifact)
      : source_(source), artifact_(artifact), builder_(artifact.context) {}

  CodeGenStatus run() {
    if (!mir::Verifier::verify(source_)) {
      return failure(CodeGenErrorCode::InvalidMIR,
                     "CodeGen requires MIR that passes Lions::MIR verifier");
    }
    artifact_.module->setModuleIdentifier("lions." + source_.package_name);
    artifact_.module->setSourceFileName(source_.package_name);
    artifact_.module->setTargetTriple(llvm::Triple(artifact_.options.target_triple));
    artifact_.module->setDataLayout(artifact_.target->createDataLayout());
    declareFunctions();
    for (const mir::Function &function : source_.functions) {
      if (auto status = lowerFunction(function); !status) {
        return status;
      }
    }
    createEntryWrapper();
    return CodeGenStatus::success(std::monostate{});
  }

private:
  void declareFunctions() {
    for (const mir::Function &function : source_.functions) {
      std::vector<llvm::Type *> parameters;
      parameters.reserve(function.parameters.size());
      for (mir::TypeKind parameter : function.parameters) {
        parameters.push_back(llvmType(artifact_.context, parameter));
      }
      llvm::FunctionType *type =
          llvm::FunctionType::get(llvmType(artifact_.context, function.result), parameters, false);
      llvm::Function *lowered = llvm::Function::Create(
          type, llvm::GlobalValue::ExternalLinkage, symbolName(source_.package_name, function.name),
          *artifact_.module);
      if (artifact_.options.optimization == OptimizationLevel::Os ||
          artifact_.options.optimization == OptimizationLevel::Oz) {
        lowered->addFnAttr(llvm::Attribute::OptimizeForSize);
      }
      if (artifact_.options.optimization == OptimizationLevel::Oz) {
        lowered->addFnAttr(llvm::Attribute::MinSize);
      }
      functions_.emplace(function.id.value(), lowered);
    }
  }

  llvm::Value *value(mir::ValueID id) const {
    const auto found = values_.find(id.value());
    return found == values_.end() ? nullptr : found->second;
  }

  CodeGenStatus lowerFunction(const mir::Function &function) {
    llvm::Function *lowered = functions_.at(function.id.value());
    llvm::BasicBlock *entry = llvm::BasicBlock::Create(artifact_.context, "entry", lowered);
    builder_.SetInsertPoint(entry);
    values_.clear();
    for (const mir::Instruction &instruction : function.values) {
      llvm::Value *result = nullptr;
      switch (instruction.opcode) {
      case mir::Opcode::Parameter:
        result = lowered->getArg(instruction.parameter_index);
        result->setName("arg" + std::to_string(instruction.parameter_index));
        break;
      case mir::Opcode::ConstantInt:
        result = llvm::ConstantInt::getSigned(llvm::Type::getInt64Ty(artifact_.context),
                                              instruction.integer);
        break;
      case mir::Opcode::ConstantBool:
        result =
            llvm::ConstantInt::get(llvm::Type::getInt1Ty(artifact_.context), instruction.boolean);
        break;
      case mir::Opcode::Negate:
        result = builder_.CreateNeg(value(instruction.operands[0]), "neg");
        break;
      case mir::Opcode::LogicalNot:
        result = builder_.CreateNot(value(instruction.operands[0]), "not");
        break;
      case mir::Opcode::Add:
        result = builder_.CreateAdd(value(instruction.operands[0]), value(instruction.operands[1]),
                                    "add");
        break;
      case mir::Opcode::Subtract:
        result = builder_.CreateSub(value(instruction.operands[0]), value(instruction.operands[1]),
                                    "sub");
        break;
      case mir::Opcode::Multiply:
        result = builder_.CreateMul(value(instruction.operands[0]), value(instruction.operands[1]),
                                    "mul");
        break;
      case mir::Opcode::Divide:
      case mir::Opcode::Remainder:
        result = lowerCheckedDivision(instruction);
        break;
      case mir::Opcode::Equal:
        result = builder_.CreateICmpEQ(value(instruction.operands[0]),
                                       value(instruction.operands[1]), "eq");
        break;
      case mir::Opcode::NotEqual:
        result = builder_.CreateICmpNE(value(instruction.operands[0]),
                                       value(instruction.operands[1]), "ne");
        break;
      case mir::Opcode::Less:
        result = builder_.CreateICmpSLT(value(instruction.operands[0]),
                                        value(instruction.operands[1]), "lt");
        break;
      case mir::Opcode::LessEqual:
        result = builder_.CreateICmpSLE(value(instruction.operands[0]),
                                        value(instruction.operands[1]), "le");
        break;
      case mir::Opcode::Greater:
        result = builder_.CreateICmpSGT(value(instruction.operands[0]),
                                        value(instruction.operands[1]), "gt");
        break;
      case mir::Opcode::GreaterEqual:
        result = builder_.CreateICmpSGE(value(instruction.operands[0]),
                                        value(instruction.operands[1]), "ge");
        break;
      case mir::Opcode::LogicalAnd:
      case mir::Opcode::LogicalOr:
        return failure(CodeGenErrorCode::InvalidMIR,
                       "short-circuit operations require CFG MIR and cannot be eagerly lowered");
      case mir::Opcode::Call: {
        std::vector<llvm::Value *> arguments;
        arguments.reserve(instruction.operands.size());
        for (mir::ValueID operand : instruction.operands) {
          arguments.push_back(value(operand));
        }
        result = builder_.CreateCall(functions_.at(instruction.callee.value()), arguments,
                                     instruction.type == mir::TypeKind::Void ? "" : "call");
        break;
      }
      }
      if (result == nullptr) {
        return failure(CodeGenErrorCode::InvalidMIR, "MIR instruction produced no LLVM value");
      }
      values_.emplace(instruction.id.value(), result);
    }

    if (function.entry.terminator.kind != mir::TerminatorKind::Return) {
      return failure(CodeGenErrorCode::InvalidMIR,
                     "Book 1 CodeGen only accepts return terminators");
    }
    if (function.entry.terminator.value.isValid()) {
      builder_.CreateRet(value(function.entry.terminator.value));
    } else {
      builder_.CreateRetVoid();
    }
    return CodeGenStatus::success(std::monostate{});
  }

  llvm::Value *lowerCheckedDivision(const mir::Instruction &instruction) {
    llvm::Value *left = value(instruction.operands[0]);
    llvm::Value *right = value(instruction.operands[1]);
    llvm::Function *function = builder_.GetInsertBlock()->getParent();
    llvm::BasicBlock *zero = llvm::BasicBlock::Create(artifact_.context, "div.zero", function);
    llvm::BasicBlock *nonzero =
        llvm::BasicBlock::Create(artifact_.context, "div.nonzero", function);
    llvm::BasicBlock *normal = llvm::BasicBlock::Create(artifact_.context, "div.normal", function);
    llvm::BasicBlock *overflow =
        llvm::BasicBlock::Create(artifact_.context, "div.overflow", function);
    llvm::BasicBlock *done = llvm::BasicBlock::Create(artifact_.context, "div.done", function);

    llvm::Value *is_zero = builder_.CreateICmpEQ(
        right, llvm::ConstantInt::get(llvm::Type::getInt64Ty(artifact_.context), 0), "iszero");
    builder_.CreateCondBr(is_zero, zero, nonzero);

    builder_.SetInsertPoint(zero);
    llvm::Function *trap =
        llvm::Intrinsic::getOrInsertDeclaration(artifact_.module.get(), llvm::Intrinsic::trap);
    builder_.CreateCall(trap);
    builder_.CreateUnreachable();

    builder_.SetInsertPoint(nonzero);
    llvm::Value *is_min = builder_.CreateICmpEQ(
        left, llvm::ConstantInt::getSigned(llvm::Type::getInt64Ty(artifact_.context),
                                           std::numeric_limits<std::int64_t>::min()));
    llvm::Value *is_minus_one = builder_.CreateICmpEQ(
        right, llvm::ConstantInt::getSigned(llvm::Type::getInt64Ty(artifact_.context), -1));
    builder_.CreateCondBr(builder_.CreateAnd(is_min, is_minus_one), overflow, normal);

    builder_.SetInsertPoint(normal);
    llvm::Value *ordinary = instruction.opcode == mir::Opcode::Divide
                                ? builder_.CreateSDiv(left, right, "div")
                                : builder_.CreateSRem(left, right, "rem");
    builder_.CreateBr(done);
    llvm::BasicBlock *normal_end = builder_.GetInsertBlock();

    builder_.SetInsertPoint(overflow);
    llvm::Value *overflow_value = instruction.opcode == mir::Opcode::Divide
                                      ? static_cast<llvm::Value *>(left)
                                      : static_cast<llvm::Value *>(llvm::ConstantInt::get(
                                            llvm::Type::getInt64Ty(artifact_.context), 0));
    builder_.CreateBr(done);
    llvm::BasicBlock *overflow_end = builder_.GetInsertBlock();

    builder_.SetInsertPoint(done);
    llvm::PHINode *phi =
        builder_.CreatePHI(llvm::Type::getInt64Ty(artifact_.context), 2,
                           instruction.opcode == mir::Opcode::Divide ? "div.safe" : "rem.safe");
    phi->addIncoming(ordinary, normal_end);
    phi->addIncoming(overflow_value, overflow_end);
    return phi;
  }

  void createEntryWrapper() {
    if (source_.package_name != "main") {
      return;
    }
    const mir::Function *main_function = nullptr;
    for (const mir::Function &function : source_.functions) {
      if (function.name == "main" && function.parameters.empty() &&
          function.result == mir::TypeKind::Void) {
        main_function = &function;
        break;
      }
    }
    if (main_function == nullptr) {
      return;
    }
    llvm::FunctionType *type =
        llvm::FunctionType::get(llvm::Type::getInt32Ty(artifact_.context), false);
    llvm::Function *entry =
        llvm::Function::Create(type, llvm::GlobalValue::ExternalLinkage, "main", *artifact_.module);
    llvm::BasicBlock *body = llvm::BasicBlock::Create(artifact_.context, "entry", entry);
    builder_.SetInsertPoint(body);
    builder_.CreateCall(functions_.at(main_function->id.value()));
    builder_.CreateRet(llvm::ConstantInt::get(llvm::Type::getInt32Ty(artifact_.context), 0));
  }
};

} // namespace

Artifact::Artifact(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Artifact::Artifact(Artifact &&) noexcept = default;
Artifact &Artifact::operator=(Artifact &&) noexcept = default;
Artifact::~Artifact() = default;

CodeGenStatus Artifact::verify() const {
  std::string message;
  llvm::raw_string_ostream stream(message);
  if (llvm::verifyModule(*impl_->module, &stream)) {
    stream.flush();
    return failure(CodeGenErrorCode::LLVMVerificationFailed,
                   "LLVM verifier rejected module: " + message);
  }
  return CodeGenStatus::success(std::monostate{});
}

CodeGenStatus Artifact::optimize() {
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
  llvm::PassBuilder builder(impl_->target.get());
  builder.registerModuleAnalyses(modules);
  builder.registerCGSCCAnalyses(cgscc);
  builder.registerFunctionAnalyses(functions);
  builder.registerLoopAnalyses(loops);
  builder.crossRegisterProxies(loops, functions, cgscc, modules);
  const llvm::OptimizationLevel level = llvmOptimizationLevel(impl_->options.optimization);
  llvm::ModulePassManager pipeline = level == llvm::OptimizationLevel::O0
                                         ? builder.buildO0DefaultPipeline(level)
                                         : builder.buildPerModuleDefaultPipeline(level);
  pipeline.run(*impl_->module, modules);
  impl_->optimized = true;
  return verify();
}

CodeGenStatus Artifact::emitObject(const std::string &path) {
  if (path.empty()) {
    return failure(CodeGenErrorCode::ObjectEmissionFailed, "object output path is empty");
  }
  if (auto status = optimize(); !status) {
    return status;
  }

  int descriptor = -1;
  llvm::SmallString<256> temporary;
  const std::error_code create_error =
      llvm::sys::fs::createUniqueFile(path + ".tmp-%%%%%%", descriptor, temporary);
  if (create_error) {
    return failure(CodeGenErrorCode::ObjectEmissionFailed,
                   "cannot create temporary object beside '" + path +
                       "': " + create_error.message());
  }
  {
    llvm::ToolOutputFile output(temporary, descriptor);
    llvm::legacy::PassManager passes;
    if (impl_->target->addPassesToEmitFile(passes, output.os(), nullptr,
                                           llvm::CodeGenFileType::ObjectFile,
                                           /*DisableVerify=*/false)) {
      return failure(CodeGenErrorCode::ObjectEmissionFailed,
                     "target cannot emit an object file for " + impl_->options.target_triple);
    }
    passes.run(*impl_->module);
    output.os().flush();
    if (output.os().has_error()) {
      return failure(CodeGenErrorCode::ObjectEmissionFailed,
                     "failed while writing temporary object for '" + path + "'");
    }
    output.keep();
  }
  const std::error_code rename_error = llvm::sys::fs::rename(temporary, path);
  if (rename_error) {
    static_cast<void>(llvm::sys::fs::remove(temporary));
    return failure(CodeGenErrorCode::ObjectEmissionFailed,
                   "cannot publish object '" + path + "': " + rename_error.message());
  }
  return CodeGenStatus::success(std::monostate{});
}

void Artifact::printLLVM(std::ostream &stream) const {
  llvm::raw_os_ostream llvm_stream(stream);
  impl_->module->print(llvm_stream, nullptr);
  llvm_stream.flush();
}

const std::string &Artifact::targetTriple() const noexcept { return impl_->options.target_triple; }

CodeGenResult<Artifact> CodeGenerator::generate(const mir::Module &module, CodeGenOptions options) {
  auto verified = mir::Verifier::verify(module);
  if (!verified) {
    return CodeGenResult<Artifact>::failure(
        CodeGenError{CodeGenErrorCode::InvalidMIR,
                     "MIR verification failed before LLVM lowering: " + verified.error().message});
  }
  static std::once_flag initialize_target;
  static bool target_initialization_failed = false;
  std::call_once(initialize_target, [] {
    target_initialization_failed =
        llvm::InitializeNativeTarget() || llvm::InitializeNativeTargetAsmPrinter();
  });
  if (target_initialization_failed) {
    return CodeGenResult<Artifact>::failure(CodeGenError{
        CodeGenErrorCode::TargetUnavailable, "LLVM native target initialization failed"});
  }
  if (options.target_triple.empty()) {
    return CodeGenResult<Artifact>::failure(
        CodeGenError{CodeGenErrorCode::TargetUnavailable, "target triple is empty"});
  }
  const llvm::Triple triple(llvm::Triple::normalize(options.target_triple));
  std::string target_error;
  const llvm::Target *target = llvm::TargetRegistry::lookupTarget(triple, target_error);
  if (target == nullptr) {
    return CodeGenResult<Artifact>::failure(CodeGenError{
        CodeGenErrorCode::TargetUnavailable,
        "LLVM target lookup failed for '" + options.target_triple + "': " + target_error});
  }
  llvm::TargetOptions target_options;
  std::unique_ptr<llvm::TargetMachine> machine(
      target->createTargetMachine(triple, "generic", "", target_options, llvm::Reloc::PIC_,
                                  std::nullopt, codeGenOptimizationLevel(options.optimization)));
  if (machine == nullptr) {
    return CodeGenResult<Artifact>::failure(
        CodeGenError{CodeGenErrorCode::TargetUnavailable,
                     "LLVM could not create TargetMachine for '" + options.target_triple + "'"});
  }
  options.target_triple = triple.str();
  auto implementation = std::make_unique<Artifact::Impl>(std::move(options), std::move(machine));
  if (auto status = ModuleLowering(module, *implementation).run(); !status) {
    return CodeGenResult<Artifact>::failure(status.error());
  }
  Artifact artifact(std::move(implementation));
  if (auto status = artifact.verify(); !status) {
    return CodeGenResult<Artifact>::failure(status.error());
  }
  return CodeGenResult<Artifact>::success(std::move(artifact));
}

} // namespace lions::codegen
