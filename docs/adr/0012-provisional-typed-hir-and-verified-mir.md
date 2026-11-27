<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0012：provisional typed HIR 与强制 verified MIR 边界

## 状态

Accepted，2026-08-22。

其中第 1 卷 provisional HIR/MIR node、单块 value-before-use 表示与 module-local identity 已由
[ADR-0020](0020-typed-hir-place-mir-and-phase-verification.md) 取代；本 ADR 的 mandatory verifier、fail-closed
CodeGen boundary 与旧路径回归要求继续有效。

## 背景

直接从 AST 生成 LLVM IR 会把源码结构、名字解析、控制流语义和 target lowering 混在一个阶段。
后续加入完整 Go control flow、defer、panic、interface、GC barrier 与 safepoint 时，这种边界无法局部
验证，也无法在不重跑 Parser/Sema 的情况下测试 lowering。

本决定使用三个本地源码锚点：Go 的 `cmd/compile/internal/ssa/func.go` 中 `Func.NewBlock` 把 block
身份纳入 IR 所有权，`value.go`/`block.go` 分开 value 与 control；rustc 的
`rustc_middle/src/mir/mod.rs` 用 `Body` 和 `BasicBlockData` 保存 MIR，
`rustc_mir_transform/src/pass_manager.rs::validate_body` 在 pass 边界调用 validator；LLVM 的
`llvm/lib/IR/Verifier.cpp::verifyModule` 则证明后端 IR 仍需要独立结构验证。Lions 第 1 卷只采用这些
工程原则，不声称复制它们的完整 IR。

## 决定

1. HIR 只由已经成功且 identity 相符的 AST + `SemanticModel` + SourceManager 生成。它显式携带
   `TypeKind`、resolved function/local identity 与 `SourceSpan`，不根据 spelling 重做名字解析，也
   不接受另一 session 中碰巧相同的 NodeID。
2. MIR 只由 HIR 生成；CodeGen 只接受通过 `mir::Verifier` 的 MIR。Frontend 在 lowering 后和进入
   CodeGen 前都执行 fail-closed 检查。
3. 第 1 卷 MIR 是单 source-level entry block、value-before-use 的 SSA-like 表示。dense/unique
   function identity、parameter completeness/order、operand dominance、known opcode/type、call
   signature、terminator 和 Error value 都是 verifier invariant。
4. HIR/MIR dump 按 source/function/value 顺序确定性输出，作为调试协议与 golden evidence；其文本
   schema 和 C++ node 集合仍是 provisional，不是 public serialization format。
5. `&&`/`||` 需要 branch-form CFG 才能保持 Go short-circuit 语义。当前 Sema/MIR verifier 拒绝它们，
   禁止 eager lowering。完整 CFG、phi、effect 与 pass invalidation 属于第 4 卷。
6. `FunctionID`、`LocalID`、`ExprID`、`ValueID` 都是 module/session-local identity，不进入 ABI、archive
   或增量 cache key。

## 后果

- 后端不再接触 AST spelling 或 scope，可以针对手工构造的非法 MIR 单独验证 failure containment。
- 第 2—3 卷可以扩充 syntax/type side table；第 4 卷可以版本化迁移 HIR/MIR，而不改变 Driver、
  SourceManager、DiagnosticEngine 与 component DAG。
- 第 1 卷只有无分支主路径；LLVM lowering 为安全除法产生的内部 block 是 target semantic expansion，
  不是当前 MIR 已经具备通用 CFG 的证据。

## 验证

`tests/IR/IRTest.cpp` 检查 typed HIR、MIR dump、lowering 与破坏 terminator 的负例；
`tests/CodeGen/CodeGenTest.cpp` 再证明未通过 verifier 的 MIR 不能进入 LLVM。CTest 入口分别是
`book01.ir-unit` 和 `book01.codegen-unit`。
