<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0019：Source-backed Semantic Core、Type Identity 与最小 Importer

> 状态：Accepted  
> 日期：2026-08-24  
> 决策范围：Book 3 Chapter 01—10 semantic model、Parse→Sema dependency、source importer  
> 部分取代：ADR-0011 第 1 项的 `Sema` direct-dependency allowlist；其 side-table/error-recovery 决定继续有效

> 注：这是 Chapter 10 checkpoint 的历史决策记录。当前章节和验收状态以本卷
> [`README`](../books/03-type-system-generics/README.md) 为准。

## Context

ADR-0016 固定完整 Go syntax 的 authoritative representation 为 source-backed lossless `SyntaxTree`，ADR-0018
固定 package semantic query/recovery envelope。第 3 卷继续实现时必须回答：Sema 如何消费 tree、object/type/value
如何拥有稳定身份、跨包源码如何加载，以及错误值如何继续而不污染 lowering。

旧 Book 1 `Sema::analyze(ast::File)` 只支持 vertical slice 的 int/bool/function/local AST，不能承载完整 Go syntax。
若复制第二套 parser/AST，会让 Book 2 的零差异 acceptance 与 Book 3 的 semantic input 脱节；若把 semantic fields
写回 `SyntaxNode`，lossless tree 又会失去 immutable/source-only 边界。

固定 `types2` 的 `Scope/Object/Type/operand`、`collectObjects -> objDecl`、`importPackage`、assignment/call/builtin/
selector 路径表明：syntax identity、semantic identity、dependency/load identity必须分开，但由单向 pipeline 连接。

## Decision

1. Book 3 Sema 允许直接依赖 `Parse` 与 `Lex`，消费完整 `TokenBuffer + SyntaxTree`；Parse 仍不得依赖 Sema。
   component layer 因此调整为 Parse 20、Sema 30、HIR 40、MIR 50、CodeGen 60、Frontend 70、Driver 80。
2. `collectFileObjects` 是 source-backed semantic projection，不是第二个 syntax acceptance parser。FileID/token/tree
   identity 破损为 hard `PackageModelError`；tree recovery 为 `PackageModelIssue` 并继续。
3. scope/object/type/expression 使用 session-local 32-bit dense ID。immutable syntax tree 不携带 resolved object、
   TypeID、constant、selection 或 recovery mutation；这些由 owned side tables 保存。
4. unnamed structural type 在 `TypeContext` intern；defined named type每个 declaration 分配新 identity；alias 在
   identity/underlying query 中透明；invalid type为 canonical recovery。
5. declaration collection 与 completion 分开。`DeclarationGraph` edge 显式区分 direct/indirect type、value 与
   initialization dependency，SCC 只在全 type edge 且存在 indirection 时合法。
6. constant value用 arbitrary-precision integer 与 normalized rational/complex components，不经 host integer/double。
   当前 `int/uint/uintptr` representability 使用固定 x86-64 Book 1 target profile。
7. expression result由 `OperandMode + TypeID + ConstantValue + ObjectID` 表示；wrong context 返回稳定 checker error，
   invalid operand传播时抑制 dependent error。
8. assignment、conversion、call、builtin 与 selector 都是消费 semantic ID 的 kernel API。它们不决定 evaluation
   order、runtime layout、interface satisfaction 或 generic inference。
9. `PackageSourceProvider` 是第 3 卷 importer seam。in-memory 与 explicit-root filesystem provider 必须返回
   logical path、canonical identity 和 ordered files；loader 保留 diamond identity、internal/missing/cycle/category
   recovery。module/archive/cache/network/parallel selection 不进入本接口实现。
10. `PackageSemanticArtifact` 可拥有 immutable `SemanticPackageModel`，但只有达到 Finalized 且无 recovery 时可
    lowering。Chapter 01—10 的 model/core 完成不冒充 Chapter 11—18 或 `book-03-final`。
11. Book 1 AST Sema 继续只作为 regression；新功能不得向旧 AST pipeline 反向填充完整 Go semantic claims。

## Consequences

正面结果：

- Book 2 syntax acceptance 与 Book 3 semantic input 只有一条生产数据链；
- object/type/expression facts 可以稳定 dump，并由 HIR 按 ID 消费；
- exact constant、cycle、invalid object/type/operand 和 imported package recovery 可以组合；
- importer provider 可在第 9 卷替换，而 package semantic identity 不变；
- architecture validator 可以阻止 Parse→Sema 反向依赖。

成本与限制：

- Sema 不再与 Parse 同层，所有下游 layer 整体上移；
- source projection 与 semantic kernel 需要分别测试，Chapter 18 仍必须导入 types2/go-types differential；
- filesystem provider在固定旧 libstdc++ host 上需要独立 `stdc++fs` link；
- interface/method set/type set/generic/control/init 的语义仍明确未完成。

## Rejected Alternatives

- 扩展旧 arena AST 作为完整 Go semantic input：会产生与 lossless SyntaxTree 平行的长期 syntax truth。
- Sema 重新按 token 接受 grammar：会让 Book 2 differential 失去约束力。
- 所有 unnamed type 都 fresh allocate：identity/format/cache 依赖 pointer order，结构 equality 成本扩散。
- 所有 type 都 structural intern：两个 defined named type会错误 identical。
- import path直接当 canonical directory：symlink/alias 会制造重复 package identity。
- 在第 3 卷实现 module/cache：扩大当前 source-semantics scope，并提前冻结第 9 卷 policy。
- semantic error直接中止 package：无法保存无关 declaration facts，也无法验证 recovery isolation。

## Evidence

- [`../books/03-type-system-generics/01-package-file-scope-object.md`](../books/03-type-system-generics/01-package-file-scope-object.md)
  至 [`../books/03-type-system-generics/10-struct-embedding-selector.md`](../books/03-type-system-generics/10-struct-embedding-selector.md)。
- [`../../include/lions/Sema/SemanticCore.h`](../../include/lions/Sema/SemanticCore.h)、
  [`../../include/lions/Sema/PackageModel.h`](../../include/lions/Sema/PackageModel.h)。
- [`../../include/lions/Frontend/SourcePackageLoader.h`](../../include/lions/Frontend/SourcePackageLoader.h)。
- [`../../tests/Sema/SemanticCoreTest.cpp`](../../tests/Sema/SemanticCoreTest.cpp) 与 `book03.chapter-01`—`10`。
- [`../../config/semantics/go1.24.6-static-semantics-coverage.json`](../../config/semantics/go1.24.6-static-semantics-coverage.json)：
  本 ADR 落地时 Chapter 00—10 verified、11—18 planned；当前文件保留后续章节的实时状态。

## Supersession Conditions

若 Sema 不再消费 authoritative SyntaxTree、允许 semantic mutation 写回 syntax、改变 named/alias identity、让
provider 返回不稳定 canonical package、用 machine floating point 代替 exact constant，必须新增 superseding ADR。
第 11—18 章在这些接口上增加 method set、dynamic type、generic、statement/init 与 differential，不需要替代本 ADR。
