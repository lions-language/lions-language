<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0018：Session-local Package Semantic Query、恢复产物与 Spec Coverage

> 状态：Accepted  
> 日期：2026-08-24  
> 决策范围：Book 3 semantic query identity、artifact ownership、query recovery、static-semantics inventory

## Context

第 2 卷已稳定完整 Go 1.24.6 `SyntaxTree`，第 1 卷也已有 session-local、non-caching
`QueryContext`。第 3 卷若直接从每个 file 递归检查 expression，会破坏 package scope、跨文件 declaration、
import dependency 和 initialization order 的共同边界；若所有 semantic error 都返回 `QueryError`，又无法在
错误 package 中保留无关 declaration 的类型结果。

固定 Go 1.24.6 `types2.Config.Check` 以 package path 和 file set 创建 `Package`；
`Checker.checkFiles` 依次执行 file 初始化、object collection、package object checking、delayed body、cleanup
与 initialization order，并通过 `Info` 独立保存 Types/Defs/Uses/Instances/Selections/Scopes/InitOrder。
`Checker.Files` 还明确避免因局部错误提前退出。

同时，仅靠手写 19 个章节标题不能证明 Go Spec 静态语义已经有 owner。需要把固定 spec inventory 与
checker/test evidence 机器连接起来。

## Decision

1. 第 3 卷顶层语义查询固定为 `PackageSemanticsQuery`，stable name 为
   `sema.package-semantics`。查询单位是 package，不是独立 file 或 expression。
2. `PackageQueryKey` 由非空 package path 与非空、有序、有效且无重复的 `FileID` 集合组成。文件顺序参与
   equality 和 description，禁止 caller 在 key 外隐式改变 source order。
3. `PackageQueryKey` 明确是 `CompilationSession` 内身份。它不得进入 archive、persistent cache，不能跨
   `SourceManager` 或 process 比较。第 02 章负责 canonical source-package path/selection；第 09 卷若引入
   persistent artifact key，必须另行版本化。
4. query value 为不可变、owned `PackageSemanticArtifact`。artifact 记录 key、最远完成 phase、semantic error
   count 和 recovery values；只有 finalized、零 error、零 recovery 的 artifact 可以 lowering。
5. localized source/dependency failure 通过 successful query value 恢复。recovery 明确区分 invalid
   object/type/operand/incomplete package 与 syntax/cycle/missing provider/provider failure/resource limit reason。
6. `recoverPackageSemantics` 只把 cycle、missing provider 和 provider failure 转换为 incomplete-package。
   Empty name、duplicate provider、query identity conflict 等 registry/wiring 损坏仍返回 hard `QueryError`。
7. query cycle 必须保留 closed deterministic dependency chain；传播到 caller artifact 时，artifact key 必须是
   caller，不能把 dependency artifact 冒充 caller 结果。
8. `QueryContext` 在 Book 3 仍为 session-local、single-thread consumed、non-caching。immutable
   `shared_ptr` result ownership 不代表 memoization；重复 query 仍执行 provider。
9. 固定 Go spec 的全部 128 个 `<h2>/<h3>` heading 必须分类为第 3 卷 static-semantic scope 或带 owner/reason
   的 outside scope。当前 108 个 in-scope heading 必须覆盖第 00—18 章 exact owner set。
10. coverage status 为 planned/partial/implemented/verified。planned record 不得写 observed evidence；verified
    必须有真实 implementation anchor 和 positive/negative/recovery test。heading ownership 不替代逐条规范
    requirement、差分或全卷 gate。
11. Book 1 `Sema::analyze(ast::File, ...)` 继续作为旧 vertical-slice regression；它不被重新命名为完整 Go
    checker。Book 3 只能在同一 production component/query boundary 上逐步迁移，不建立第二个长期 pipeline。

## Consequences

正面结果：

- package scope/import/init 的计算拥有正确顶层 identity；
- dependency cycle 可诊断、可恢复、不会 C++ stack overflow；
- invalid semantic value 可以抑制级联错误，同时由 lowering fail closed；
- future object/type/constant/selection/instance tables 可以在 artifact boundary 后演进；
- 章节状态能被固定 spec inventory 与真实 evidence 反驳。

成本与限制：

- ordered `FileID` key 仍依赖 caller；第 02 章必须补 canonical loader/selection contract；
- non-caching provider 会重复工作，在正确 invalidation protocol 前接受该成本；
- heading 是 coverage inventory 粒度，不是规范句子粒度，后续章节必须继续拆 requirement；
- 当前 artifact 只是 envelope，不含完整 typed semantic tables，也未接入 `lion` action。

## Rejected Alternatives

- 每 file 一个 checker，再合并结果：无法正确重建 package/file scope、method association 和 init graph。
- query key 只使用 package path：同一路径的 source set/order 变化不会进入 identity，结果可能串用。
- query key 使用物理绝对路径并持久化：破坏 virtual source、reproducibility 与 session-local source identity。
- 任何 semantic error 都返回 `QueryError`：失去 error type/value recovery 和无关 declaration annotation。
- registry identity conflict 也转成 invalid type：会把 compiler wiring bug 伪装成用户源码错误。
- 在 provider 内私藏 cache：没有 dependency/invalidation/schema，无法证明结果正确。
- 只维护人工章节表：spec 升级或章节移动时无法检测遗漏 heading。

## Evidence

- [`../books/03-type-system-generics/00-from-syntax-tree-to-semantic-graph.md`](../books/03-type-system-generics/00-from-syntax-tree-to-semantic-graph.md)：本地源码推导、cycle 路径和复现实验。
- [`../../include/lions/Sema/SemanticQuery.h`](../../include/lions/Sema/SemanticQuery.h) 与
  [`../../lib/Sema/SemanticQuery.cpp`](../../lib/Sema/SemanticQuery.cpp)：key、artifact、recovery 与 dump。
- [`../../include/lions/Frontend/SemanticQuerySupport.h`](../../include/lions/Frontend/SemanticQuerySupport.h) 与
  [`../../lib/Frontend/SemanticQuerySupport.cpp`](../../lib/Frontend/SemanticQuerySupport.cpp)：query failure 到
  semantic recovery 的边界。
- [`../../tests/Sema/SemanticQueryTest.cpp`](../../tests/Sema/SemanticQueryTest.cpp)：non-cache、key negative、
  hard failure、A-B-A cycle 与 lowering rejection。
- [`../../config/semantics/go1.24.6-static-semantics-coverage.json`](../../config/semantics/go1.24.6-static-semantics-coverage.json)
  与 [`../../utils/semantics/check_go_semantics.py`](../../utils/semantics/check_go_semantics.py)：128 heading
  分类、19 章 owner、status/evidence 和 mutation self-test。

## Supersession Conditions

把顶层 checker 改为 file query、让 source order 脱离 key、允许 recovered artifact lowering、把 session-local
`FileID` 当作 persistent identity、隐藏 cache 或降低 fixed-spec coverage 闭合要求，必须新增 superseding ADR。
第 02 章扩展 canonical package identity、第 01—17 章扩展 artifact tables 不必 supersede 本 ADR；引入并发、
memoization、incremental persistence 时必须新增 ADR 固定 dependency、invalidation、threading、schema 与迁移。
