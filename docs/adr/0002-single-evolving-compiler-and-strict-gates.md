# ADR-0002：单一演进式 Compiler 与严格 Exit Gate

> 状态：Accepted  
> 日期：2026-08-20  
> 决策范围：repository、pipeline、book order、ABI/schema stability、quality gate

## Context

教学 compiler 常先写一条 AST → LLVM 的短路径，复杂功能再重写。Lions 需要连续实现十四卷；如果第一卷的 driver、diagnostic、IR 和测试无法继续使用，书籍就会变成多个互不兼容的项目。另一风险是把早期 provisional IR 当作 public ABI，导致后续 GC/scheduler/FFI 研究无法修正设计。

## Decision

1. 只维护一棵 Lions source tree 和一条 production-bound pipeline，不建立独立 toy/production compiler。
2. 第一卷 minimal language subset 必须使用正式 `Driver`、immutable `Invocation`、per-compilation `Session`、`SourceManager`、`DiagnosticEngine`、non-caching `QueryContext`/provider、HIR/MIR seam、LLVM/object/link 和统一 test harness。
3. 十四卷按编号严格实现。上一卷 Exit Gate 未通过，不进入下一卷正式实现；允许 research spike，但不能把 spike artifact 宣称为主路径能力。
4. 稳定点分层：第 5 卷 call/lowering，第 6 卷 object/helper，第 8 卷 scheduler-integrated runtime，第 9 卷 package/module，第 11 卷 FFI，第 12 卷 asm/directive/build mode，第 14 卷 public v1。
5. `book-NN-final` 只冻结本卷已到稳定点的 contract。Provisional representation 可以迁移，但必须 version bump、producer/consumer 同步、rejection test、migration note 和受影响 corpus 重跑。
6. 每个跨层数据/operation 记录 producer、consumer、semantics、ownership/lifetime、failure behavior 和 evidence。
7. Correctness、silent miscompile、crash、deadlock、data corruption、unclassified difference/skip 和 missing required test 的 gate budget 为 0。

## Consequences

正面结果：

- 第一卷工程基础会被后续真实使用，而不是示例后丢弃。
- ABI/runtime 研究可以在明确稳定点前修订，不制造虚假兼容。
- 每次 migration 都能知道需要重跑哪些 test。
- 书籍顺序与 implementation dependency 保持一致。

必须承担的成本：

- 早期 vertical slice 比直接调用 LLVM 多出 session、diagnostic、IR 和 verifier 工作。
- 某卷出现架构 blocker 时必须停线，不能靠“后面再修”维持进度。
- 迁移 provisional schema 仍需双边 test 和记录。

## Rejected Alternatives

- 第一卷单独 toy compiler、后续重写：不能形成连续工程证据。
- 第一卷直接实现完整 query cache：query identity 尚不稳定，复杂度和错误失效风险过高。
- 第 5 卷一次冻结所有 ABI：GC/scheduler/cgo/asm 证据尚不存在。
- 多卷并行修改相同 ABI：producer/consumer 容易在共享工作树中失配。

## Evidence

- Clang `Driver::BuildCompilation` 与 `CompilerInstance::ExecuteAction` 的 driver/frontend separation。
- rustc `run_compiler`、`DEFAULT_QUERY_PROVIDERS` 与 `create_and_enter_global_ctxt` 的 session/provider/lifetime boundary。
- Go `gc.Main` 中 wrapper、escape、barrier、compile queue 和 object emission 的 phase dependency。
- [`../design/roadmap-and-release-gates.md`](../design/roadmap-and-release-gates.md) 与 [`../quality/release-profile.md`](../quality/release-profile.md)。

## Supersession Conditions

改变十四卷顺序、创建第二条 production compiler pipeline、提前 public freeze 或降低 failure budget，必须新增 superseding ADR，说明为何现有 gate 无法满足以及如何迁移所有 book tag/corpus。

