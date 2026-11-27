<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0011：不可变 AST 之外的语义 side table 与 Error type 恢复

## 状态

Accepted，2026-08-22。

## 背景

第 09 章把 AST 定义为 session-local、arena-owned、构造后不可变的源码结构。名字解析和类型检查
如果把 symbol/type 直接回填进 AST，会破坏这一所有权契约，也会迫使 Parser 依赖 Sema。另一方面，
遇到 `ErrorExpr`、未定义名字或类型不匹配后立即退出，会让一次编译只能报告第一个错误，并使后续
HIR 无法验证恢复边界。

本决定参考三个本地实现事实：

- Go `cmd/compile/internal/types2/resolver.go` 的 `Checker.collectObjects` 先收集 package object，
  `check.go` 的 `Checker.environment` 再用 scope 链检查函数体；
- rustc `rustc_hir_typeck/src/lib.rs` 的 `typeck_with_inspect` 返回独立的
  `TypeckResults`，并通过 error type 抑制级联错误；
- Clang `clang/lib/Sema/SemaDecl.cpp` 的 `Sema::CheckFunctionDeclaration` 与
  `Sema::ActOnFinishFunctionBody` 区分 declaration/signature 与 body 检查。

## 决定

1. `Lions::Sema` 是只依赖 `Basic` 与 `AST` 的 compiled static component；Parse 永不调用 Sema。
2. `Sema::analyze` 分两遍执行：先预声明全部 function/signature，再按 lexical scope 检查 body。
3. AST 保持不可变。声明绑定、identifier resolution 与 expression type 写入 session-local
   `SemanticModel` side table，键使用 AST `NodeID`，值使用 dense `SymbolID`。
4. `ErrorExpr` 和依赖既有错误的表达式得到 `TypeKind::Error`。`Error` 与任意期望类型兼容，仅用于
   抑制级联诊断；带 `Error` 的程序不得进入 verified MIR 或 LLVM。
5. `SemanticModel` 记录其借用的 AST root 与 SourceManager identity，并只在 analysis complete、无
   semantic/prior error、未见 recovery node 时标记为 lowering-valid；HIR 必须核对三项条件，禁止把
   另一 session 中碰巧相同的 NodeID 与 side table 配对。
6. `func main` 的无参数、无结果规则在 Sema 检查，不由 linker 或 entry wrapper 猜测。
7. Book 1 的 `int` 固定为 Linux x86-64 target word，即后端 `i64`；完整 untyped constant、target
   dependent representability 与泛型类型系统仍归第 3 卷，不能把当前枚举宣称为最终 type model。

## 后果

- 同一 recovery AST 可以继续进入 Sema 并产生可检查 side table，Parser API 不变。
- HIR 只能消费 AST + `SemanticModel`，不重新做名字查找或根据 spelling 猜类型。
- 后续扩展 scope/type 时可版本化迁移 side table，而不改变 AST ownership。
- `SymbolID` 与 `NodeID` 都是 session-local，不得进入 package archive 或增量 cache key。

## 验证

`tests/Sema/SemaTest.cpp` 覆盖前向 function 调用、block scope、参数/局部变量、bool/int、调用、
return、重复/未定义名字、main signature 与 recovery node；`book01.sema-unit` 是 gate 入口。
