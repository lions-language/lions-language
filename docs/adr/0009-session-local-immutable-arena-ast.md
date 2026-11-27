<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0009：Session-local Immutable Arena AST 与受检树边界

> 状态：Accepted  
> 日期：2026-08-22  
> 决策范围：AST lifetime、allocation、NodeID、child ownership、source spelling、recovery leaf、traversal 与 dump identity

## Context

第 08 章已经把 source snapshot、lossless token/trivia 和自动分号交给 `Lions::Lex`，第 10 章将
首次让 Parser 产生 AST。若此时允许 parser 用 `new`/`delete`、`shared_ptr`、可变 child vector 和
复制 spelling 临时拼树，节点 lifetime、跨阶段 identity、错误恢复及 dump 顺序都会随 parser
实现泄漏，完整 Go grammar 到来时只能推倒重写。

固定本地源码给出互补证据。Clang `ASTContext` 用 `BumpPtrAllocator` 统一分配，`Stmt` 禁止普通
`new/delete`，节点以 `StmtClass` 和 `children()` 支持无 RTTI 遍历；Go `go/ast` 用 `Node`、
`Decl`、`Stmt`、`Expr` 和半开 `Pos/End` 固定语法分类，并保留 `BadDecl/BadStmt/BadExpr`；Go compiler
内部 `syntax` 同样区分这些类别。rustc `TypedArena`/`DroplessArena` 批量管理编译期对象，AST
`NodeId` 的 `StableHash` 则主动 panic，明确原始 AST ID 不得直接成为 incremental identity。

Book 1 固定 host C++ library 没有 `<memory_resource>`，且 AST public API 不应泄漏 LLVM allocator。
因此 Lions 需要一个小而受检的 repository-owned arena，而不是借此提高 host baseline 或让 AST
依赖 LLVM implementation type。

## Decision

1. `Lions::AST` 从 `reserved-interface` 原子升级为 `compiled-static`，公开依赖仅为
   `Lions::Basic`。AST 不依赖 Lex、Parse、Sema、Frontend、Driver 或 LLVM。
2. 一个 `ASTContext` 拥有其中全部 node 与 child array。context 不可 copy/move；node 只能由
   context factory 创建、构造后不可变、不能单独 delete，并在 context 销毁时批量释放。
3. 私有 bump arena 从 4 KiB block 开始按倍数增长，普通 block 上限 2 MiB；超大单次 allocation
   获得足以容纳请求的独立 block。所有请求检查 alignment 与 size overflow，已经返回的 node
   address 在 arena growth 后保持稳定。当前 node 必须 trivially destructible。
4. `NodeID` 是从 1 开始的 dense `uint32_t`，0 表示 invalid；它只在所属 `ASTContext` 中用于
   `lookup`、parent side table 和 debug dump。它不得直接写入跨 session cache、object、incremental
   key 或 public serialized AST；持久 identity 需要 stable file identity、span 与 schema。
5. AST 是 source-backed：identifier、integer、package/function/parameter/variable name 与 operator
   保存 `SourceSpan`，不复制 `std::string`。调用者读取 spelling 或 dump 时显式提供同一 session
   的 `SourceManager`。`SourceManager` 必须比 AST consumer 活得久。
6. node 分为 `File`、`Decl`、`Stmt`、`Expr` 四个 category；`NodeKind` 加 `classof`/`isa`/`dynCast`
   提供无 C++ RTTI 的检查访问。Book 1 concrete set 只覆盖 vertical slice，并包含
   `ErrorDecl/ErrorStmt/ErrorExpr`，让第 10 章恢复不必制造 null subtree。
7. Go 的 `true`/`false` 与 `int` 是 predeclared identifier，不是 keyword/literal node；Book 1 AST
   以 `IdentifierExpr` 保存它们，语义由 Sema 解析。syntax type position 暂时同 Go AST 一样使用
   `Expr`，不提前建立 semantic type object。
8. factory 返回 typed `ASTResult`。创建 parent 前必须验证：span valid、source-written name/operator
   非空、part/child span 被 parent 包含、child 非 null、属于同一 context、尚无 parent、同一 parent
   不重复引用、required child 存在、node budget 未耗尽。失败不得分配 node 或写入 parent edge。
9. child 只能从已经存在的 node 指向新 parent，因此构造天然 bottom-up；context 在 side table 中
   记录唯一 parent，禁止 DAG sharing 与 cycle。尚未被采用的 node 可以临时作为 root，完成的
   file tree 由 `File` 作为 root。
10. `ASTWalker` 提供 source-structural preorder 的 `enter/exit`，支持 `Continue`、`SkipChildren`、
    `Stop`；`SkipChildren` 仍配对 exit，`Stop` 立即中止且不伪造 open ancestor exit。
11. `printAST` 输出 kind、session-local ID、file/half-open byte span、operator 与 byte-escaped
    source spelling。它是确定性 debug/golden format，不是稳定的 serialized AST schema。
12. `ASTContextOptions::max_nodes` 与 `bytesAllocated()` 建立资源测试接缝。node limit 是显式
    `NodeLimitExceeded` 且不改变 context；OOM 仍遵循 host allocation failure，不在本章伪造可恢复
    user diagnostic。

## Consequences

正面结果：

- Parser 不再决定 ownership；成功与恢复节点走同一 factory 和 lifetime。
- arena growth 不移动 node，Sema side table、visitor 和 parent lookup 可以安全持有 context-local
  pointer/NodeID。
- span containment、single parent 和 cross-context rejection 在 AST boundary 一次检查，后续阶段
  无需反复猜树是否有效。
- spelling 只有 SourceManager 一份 owner，不会因 AST 节点数增加而复制 identifier/literal bytes。
- AST 不泄漏 LLVM 类型，仍维持 `AST -> Basic` 的组件方向。

必须承担的成本：

- 单个 node 不释放；错误恢复产生的废弃 leaf 也活到 context 结束。parser 必须有 node/resource
  budget，长生命周期 daemon 以后需要按 compilation/session 回收。
- parent side table 和 dense lookup vector 为每个 node 增加固定 metadata；这是受检树和 O(1)
  identity lookup 的明确成本。
- immutable bottom-up construction 要求 parser 先收集 child list 再建 parent，不能边解析边改
  `std::vector`；这是为了避免观察到半构造 AST。
- 当前 concrete kind/dump 文本是 Book 1 provisional surface；第 2 卷可以扩充或版本化，但不能
  取消 context ownership、source-backed span、recovery node、受检 edge 和 session boundary。

## Rejected Alternatives

- 每个 node 使用 `unique_ptr` tree：ownership 清楚但产生大量独立 allocation，heterogeneous child
  与恢复替换会把 allocator policy散入每个 node。
- `shared_ptr` graph：把语法树错误地建模为共享 ownership，增加 atomic/refcount 成本并允许
  cycle/DAG，无法表达唯一 parent invariant。
- public node 暴露可变 vector/string：consumer 可在不更新 parent/span/ID side table 时改树，
  verifier 失去边界。
- 直接使用 LLVM `BumpPtrAllocator`/`ArrayRef`：会把 LLVM include 与 ABI 泄漏进 AST public
  surface；Book 1 host baseline 也已有 repository-owned `ArrayRef`。
- `std::pmr::monotonic_buffer_resource`：固定 host 标准库实测没有 `<memory_resource>`；提高 host
  依赖与第 01 章 baseline 冲突。
- pointer 作为唯一 identity：单次调试可用，但 dump 不确定、lookup/side table 不紧凑，也容易
  被误写入持久状态。
- 复制 token spelling 到 AST：重复 source bytes，并使 AST 与 immutable SourceManager snapshot
  产生两个可能漂移的事实来源。
- 用 null 表示所有 parse error：consumer 无法区分 optional grammar 与 required subtree recovery，
  walker 和 dump 也看不到错误覆盖范围。

## Evidence

- [`../books/01-engineering-foundations/09-arena-ast-and-visitation.md`](../books/01-engineering-foundations/09-arena-ast-and-visitation.md)：
  三棵固定源码推导、实现主路径、边界和实验。
- [`../../include/lions/AST/ASTNode.h`](../../include/lions/AST/ASTNode.h)、
  [`../../include/lions/AST/ASTContext.h`](../../include/lions/AST/ASTContext.h)：node model、typed
  factory、NodeID 与受检 construction API。
- [`../../lib/AST/ASTContext.cpp`](../../lib/AST/ASTContext.cpp)：page-growing arena、edge validation、
  parent/lookup side table 与 transactional failure。
- [`../../include/lions/AST/ASTWalker.h`](../../include/lions/AST/ASTWalker.h)、
  [`../../lib/AST/ASTWalker.cpp`](../../lib/AST/ASTWalker.cpp)、
  [`../../lib/AST/ASTDumper.cpp`](../../lib/AST/ASTDumper.cpp)：通用遍历与安全 dump。
- [`../../tests/AST/ASTTest.cpp`](../../tests/AST/ASTTest.cpp)：vertical tree、arena growth、identity、
  traversal/dump、foreign/duplicate/reparent/span/budget 负例。

## Supersession Conditions

允许增加完整 Go node kind、lossless syntax mapping、attribute/directive attachment、stable AST
serialization、incremental identity、parallel parser arena、node compaction 或版本化 dump；这些必须
补充 compatibility、resource、determinism 与 migration evidence。

让 node 脱离 context lifetime、恢复 individual deletion、允许多 parent/cycle、复制 source spelling
作为事实来源、把 session-local NodeID 直接持久化、绕过 factory 修改 edge，或让 AST 依赖
Parse/Sema/Frontend/Driver，必须新增 superseding ADR。
