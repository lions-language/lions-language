<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0022：Target-derived Layout、Call ABI v0 与保守 LLVM Lowering

> 状态：Accepted  
> 日期：2026-08-26  
> 决策范围：Book 5 MIR → LLVM、type layout、call ABI、object publication  
> 前置决策：ADR-0013、ADR-0020、ADR-0021

## Context

ADR-0013 为 Book 1 provisional MIR 建立 LLVM verifier 与原子 object 发布，但它没有消费 Book 4 的 production
place-based MIR，也没有固定 cross-target layout、call ABI、runtime declaration、DWARF/unwind 或 optimization flag
边界。直接延用 host size 或在 lowering 分支手写 `nsw`/`inbounds`/attribute，会把 Go-compatible semantics 暴露给
LLVM poison/provenance 假设。

本地 LLVM 23 的 `DataLayout::getStructLayout`、`TargetRegistry::lookupTarget`、`Target::createTargetMachine`、
`PassBuilder::buildPerModuleDefaultPipeline` 和 `verifyModule` 提供 target/optimizer 机制，但不知道 Lions source
overflow、pointer ownership、panic edge 与 runtime safepoint。Go 1.24.6 `internal/abi` 和 `ssagen` 也表明 type layout、
ABI 与 codegen 必须有共同 owner，不能靠 linker 修补不一致。

## Decision

1. `ProductionBackend` 只接收 `mir::core::Verifier` 通过的 concrete body，并在 artifact 记录 semantic hash。
2. target triple、DataLayout、endianness、pointer/stack alignment 和 object format全部从同一个 LLVM
   `TargetMachine` 获得；当前 production target 是 x86-64 ELF 与 AArch64 ELF。
3. Lions layout engine 显式计算 offset/padding/pointer bitmap，并与相同 target 的 LLVM DataLayout/StructLayout 交叉
   校验；host `sizeof` 不参与 cross target 决策。
4. 接受 [Call ABI v0](../abi/call-abi-v0.md)：版本化、可逆 symbol encoding，x86-64 6/AArch64 8 个逻辑参数 slot，
   两个结果 slot，大 aggregate indirect 与 sret，16-byte outgoing stack alignment。
5. 接受 [LLVM lowering contract v0](../abi/llvm-lowering-v0.md)：默认不加 `nsw`/`nuw`/`inbounds`/fast-math 或未证明
   call attribute；signed div/rem 显式隔离 zero 与 min/-1。
6. LLVM verifier 在 initial lowering、optimization 后和 emission 前生效；PassBuilder 组织 O0/O1/O2/O3。
7. LLVMContext、Module 与 TargetMachine 由 move-only artifact 共同持有；object/assembly 先写同目录 temporary，再
   rename 发布。
8. aggregate object model、package function table、runtime frame layout、stack-map consumer 不在本 ADR 假装完成；
   unsupported MIR fail closed，由 Book 6—9 的版本化 contract 扩展。

## Consequences

- x86 host 可以可复现地产出 x86-64 executable 与 AArch64 object，layout 不泄漏 host 假设；
- correctness baseline 的 IR 较保守，但 O0/O2 differential 可以测量优化收益而不靠错误 flags；
- `CallABI::classify` 成为 caller/callee/object probe 的唯一分类 owner；
- runtime、GC 和 package subsystem 可以在已固定的 target/call/lowering 边界上继续演进；
- 增加 aggregate/direct-call 实现必须复用 ABI/layout API，而不能另建私有规则。

## Acceptance condition

状态升为 Accepted 需要 `book-05-final` 在 Debug/Release/Sanitize 三 profile 通过：20 章 manifest、x86-64 O0/O2
link/run 零差异、IR flag audit 全零、ABI/layout/schema 校验、DWARF/unwind/object inspection、AArch64 object smoke 和
Book 1—4 全量回归。任何项目缺失时保留 Proposed。
