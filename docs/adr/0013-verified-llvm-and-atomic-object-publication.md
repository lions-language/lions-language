<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0013：verified LLVM pipeline 与原子 object 发布

## 状态

Accepted，2026-08-22。

## 背景

“LLVM API 调用成功”并不等于 generated code 正确：错误 MIR 可能生成结构合法但语义错误的 IR，
optimizer 可能暴露 poison/UB，object writer 失败还可能在目标路径留下半个文件。第 1 卷需要的是后续
ABI/runtime 可以继续扩展的真实 backend boundary，而不是把一段 IR 文本交给系统命令碰运气。

本地 LLVM/Clang 主路径是：`clang/lib/CodeGen/CodeGenAction.cpp` 在接收 module 时调用
`llvm::verifyModule`；`clang/lib/CodeGen/BackendUtil.cpp` 建立 PassBuilder pipeline，并通过
`TargetMachine::addPassesToEmitFile` 发射目标文件；相应接口位于
`llvm/include/llvm/Passes/PassBuilder.h`、`llvm/include/llvm/Target/TargetMachine.h` 和
`llvm/include/llvm/Support/ToolOutputFile.h`。

## 决定

1. `CodeGenerator::generate` 的顺序固定为 MIR verifier → target lookup/TargetMachine → LLVM lowering
   → LLVM verifier。`Artifact::optimize` 在 optimization 前后都运行 LLVM verifier。
2. Module 必须同时设置 target triple 与由同一 `TargetMachine` 创建的 `DataLayout`；第 1 卷 reference
   target 固定为 `x86_64-unknown-linux-gnu`。
3. C++ public header 不暴露 LLVM type。`Artifact` 通过 PImpl 独占 `LLVMContext`、`Module` 和
   `TargetMachine`，明确 lifetime，并避免把 LLVM include/ABI 扩散到上游 component。
4. integer add/sub/mul 使用 two's-complement wrapping IR，不附加 `nsw`/`nuw`。signed divide/remainder
   显式检查零除数和 `MinInt / -1`，禁止让 Go 可观察语义落入 LLVM poison；零除当前调用 trap，待
   第 6 卷 runtime 后迁移为可恢复 panic contract。
5. object 先写入目标目录中的唯一临时文件，stream 保持成功后再 rename 到最终路径；任一失败清理
   临时文件，不发布损坏 artifact。
6. Book 1 symbol `lions.<package>.<function>`、C `main` wrapper 和外部 Clang/LLD link command 都是
   vertical-slice ABI。完整 calling convention、runtime entry、mangling、link driver 与 debug/unwind
   在第 5—6 卷冻结。

## 后果

- O0/O2 的每个可发布 object 都有 MIR verifier 和 LLVM verifier 双层证据。
- emission failure 不会把旧的合法 object 覆盖成部分输出。
- 当前可执行文件依赖固定 SDK 的 Clang driver 提供 CRT/LLD 参数；`lion` 本卷仍是 compile-to-object
  driver，这一点必须在 CLI 与文档中明确。

## 验证

`tests/CodeGen/CodeGenTest.cpp` 覆盖 triple/DataLayout、O2、division poison 边界、LLVM verifier、
ELF object、invalid target 与原子发布；`tests/Driver/cli_test.py` 用 `llvm-readobj` 检查 symbol，再用
固定 `clang++ -fuse-ld=lld` 链接、运行 main wrapper，并用 test-only harness 验证
`add(20, 22) == 42`。
