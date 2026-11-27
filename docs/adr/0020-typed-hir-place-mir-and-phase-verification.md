<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0020：Typed HIR、Place-based MIR 与阶段化验证

> 状态：Accepted  
> 日期：2026-08-26  
> 决策范围：Book 4 HIR/MIR identity、data model、effect、phase、verifier 与 analysis invalidation  
> 取代范围：ADR-0012 中 provisional HIR/MIR node 与单块 value-before-use 表示；其 fail-closed/codegen boundary继续有效

## Context

ADR-0012 为Book 1 vertical slice建立了typed HIR、单entry block SSA-like MIR与mandatory verifier。它只支持
`int/bool`、direct call与return，`FunctionID/LocalID/ExprID/ValueID` 也是module-local provisional identity。
Book 3完成后，production semantic input已经变为`TokenBuffer + SyntaxTree + PackageSemanticArtifact`，旧
`ast::File + SemanticModel` HIR path不再能表达完整Go source。

多值assignment、short-circuit、select、closure、defer/panic、escape与GC liveness需要显式storage、CFG、normal/panic
edge与effect。若直接扩展LLVM lowering或让每个construct临时发明helper，evaluation order与runtime boundary无法在
target-independent层验证。

本地证据包括：

- Go 1.24.6 `cmd/compile/internal/walk/order.go::order` 用temporary先固定ordering，
  `cmd/compile/internal/ssa/compile.go::Compile` 在pass pipeline中支持逐阶段`checkFunc`；
- rustc 1.98.0-nightly `rustc_middle/src/mir/mod.rs::Body` 分开local/basic block，
  `mir/syntax.rs::MirPhase` 为不同MIR阶段规定合法节点集合；
- Lions `tests/IR/IRTest.cpp` 已证明fail-closed verifier边界可行，但不证明完整source lowering。

## Decision

1. production typed HIR只消费达到Finalized、无recovery且owner/revision匹配的`PackageSemanticArtifact`；旧Book 1
   HIR pipeline只作regression，不继续承载新construct。
2. definition/body/expression/local/block都使用owner-qualified typed dense ID。C++ pointer可以是builder内部借用，
   不进入IR引用、dump、hash或serialization。
3. typed HIR显式保存resolved definition、`TypeID`、constant、selection、instance与implicit adjustment；保留仍依赖
   execution order/CFG的structured construct。
4. MIR采用`Body + Local + Place + Operand + Rvalue + Statement + Terminator + BasicBlock + SourceInfo`。它是
   place-based executable semantics，不要求source local先转成full SSA。
5. call/runtime/select/panic等可能转移control的operation显式携带normal/panic/case edge与conservative effect；
   CodeGen不得根据helper name重建effect。
6. MIR dialect按`Built -> Analyzed -> Optimized`分阶段。每阶段有合法节点集合；每个pass前后mandatory verifier，
   candidate body验证通过后才原子发布新revision。
7. analysis query key包含`BodyID + BodyRevision + AnalysisKind + Options`。pass声明required/preserved analysis并用
   change summary复核；无法证明时保守invalidate。
8. stable dump/hash使用canonical traversal，不读取object bytes/pointer/unordered iteration。Book 4只做serialization
   pre-research，不冻结package archive或disk cache。

## Consequences

正面结果：

- evaluation order、place alias、runtime effect与panic edge在LLVM之前可验证；
- interpreter、escape、liveness与pass使用同一份MIR事实；
- Book 5只消费verified target-independent contract，不再解释AST/Sema；
- malformed internal artifact可用直接negative test覆盖。

成本与限制：

- Book 1 HIR/MIR public header需要versioned migration；
- place/lifetime/effect verifier与transactional pass editor增加实现量；
- session-local ID与stable debug key并存，但disk encoding要等Book 9；
- runtime operation只有语义request，helper ABI与layout仍由Book 5—8决定。

## Rejected Alternatives

- 直接从完整AST生成LLVM：无法在runtime/backend之前单独验证求值与cleanup。
- 延续单块SSA-like MIR并为construct增加opaque opcode：place、CFG与panic successor仍不可分析。
- 一开始把source local全部做SSA：需要memory/place与effect问题先解决，会把assignment/closure语义推给phi重建。
- 允许pass暂时产生invalid MIR：failure可能在若干pass后才暴露，失去first-bad-stage证据。
- 用pointer作为跨阶段identity：arena扩容、revision与serialization都会产生不稳定引用。

## Acceptance Evidence

`book-04-final` 已提供本决策要求的证据：`tests/MIR/Book04Test.cpp` 的第 00—10、12—16 章覆盖
HIR/MIR/verifier、analysis 与 transactional pass；每个 profile 的 `book04-pass-report.json` 记录 5 个 pass、
0 verifier failure；`artifacts/quality/book-04/report.json` 记录 Debug/Release/Sanitize 各 22 个 Book 4 tests、
46 个 Book 1—3 regression，failure/error/skip 与 unclassified difference 均为 0。决策因此于 2026-08-26 Accepted。
