<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0034：Book 09 本地构建骨架与 Book 13 工具链工程闭环

> 状态：Accepted
> 日期：2026-08-28
> 决策范围：Book 09/10/13 的 package build、module、cache、CLI 与质量门职责
> 前置决策：ADR-0029、ADR-0030、ADR-0031、ADR-0032、ADR-0033
> 后续迁移：ADR-0039 将完整工具链 closure 移至 Book 22，release certification 移至 Book 23

## Context

Book 09 的 Slice 0—10 已分别实现并测试 multi-file package compiler、persistent package identity、export metadata、`.lia`、
`LinkUnit`、ActionID/cache/executor、manifest/ModuleGraph、MVS/fetch/vendor kernel 和单 package `lion` workflow。原 v1 final gate也已验证这些
component contract、一个无 import 的 production CLI fixture和若干独立 producer。

Post-final production call-chain review发现，这些证据没有组成同一个真实 `lion build`：production driver仍把当前目录的source直接投影为
一个compile action并执行single-object link；imported package metadata/archive、PackageGraph、ActionGraph、ModuleResolver、vendor/offline policy
和`LinkUnit`没有进入该路径。一个带本地`replace`依赖的package会在production semantic checking中把imported selector报告为undefined。

继续在Book 09同时关闭完整Go command/module/supply-chain工程，会让标准库、cgo和assembly之前的工作重心从compiler correctness转向工具链
外围；但把所有build integration都推迟，又会迫使Book 10继续依赖C++ harness，无法从真实package artifact自举stdlib。

## Decision

### 1. Book 09只保留Book 10必需的最小production闭环

Book 09重新打开一个remediation slice。新的report schema v2签发前，必须由唯一production `lion`路径完成：

```text
local lion.mod/go.mod
  -> local package import DAG
  -> deterministic serial dependency-order compilation
  -> dependency export metadata + .lia consumed by importer
  -> dependency ABI in compile identity/invalidation
  -> deterministic init/link plan
  -> main executable or checked non-main package
```

该slice至少覆盖同一module内library→library→main、diamond dependency、import cycle、missing package、dependency source change with stable ABI、
dependency ABI change和clean/warm rebuild closure。实现可以不复用Go内部结构，也不要求并行、网络或Go cache格式。

### 2. Book 09 v1 final降级为历史component evidence

现有`book-09-final-report-v1`、35/35三profile和300秒single-package stage不删除、不改写，也不伪装成失败；它们继续证明已实现component
的局部正确性与稳定性。但它们不再具备Book 10 production prerequisite authority，也不能证明module/action/archive组件已在CLI中组合。

Book 10的有效前置条件改为`book-09-final`的report schema v2，并消费
`config/quality/book-09-book-10-consumer-v2.json`。该文件先以`pending/book-09-remediation`记录计划边界；只有上述本地跨package fixture
真实通过、required capability全部进入production-integrated集合后，才可改为`ready/book-10`并由v2 final report签名。

### 3. Book 13统一关闭工具链工程

Book 13改名为“Go生态与工具链工程闭环”，在Book 10 stdlib、Book 11 cgo和Book 12 assembly/build mode完成后统一接管：

- `go.work`、multi-module、MVS、replace/exclude/retract的production composition；
- proxy/direct/checksum/private auth、module cache、vendor/offline与clean-room fetch；
- arbitrary package patterns、generated/embed/native inputs的完整project discovery；
- bounded parallel ActionGraph、persistent incremental compiler、跨进程cache lease与corruption recovery；
- 完整`build/test/run/install/list/env/generate/mod/work` workflow与失败恢复；
- Tier-0/Tier-1真实project的module/source/action/link differential和供应链证据。

ADR-0029—0033定义的format和component contract继续有效；本ADR改变的是production integration owner和gate解释，不重写这些历史设计。

## Consequences

- Book 10只依赖本地、hermetic、串行但真实的跨package build backbone，不依赖ambient network、vendor或完整Go command surface；
- Book 11/12通过同一local package/provider seam增加native source，不需要提前完成生态module UX；
- Book 13开始时必须消费Book 09 capability gap ledger，不能另建第二套resolver/archive/cache；
- Book 13在关闭工具链能力前不能运行宣称Tier-1 build/test 100%的final gate；Book 14仍只做feature-complete RC认证，不接收新兼容feature；
- 当前Book 09文档、quality gate和consumer manifest必须区分component evidence、production-integrated capability和deferred owner。

## Rejected alternatives

- **维持Book 09已闭卷解释**：会让Book 10依赖production中并不存在的module/action/archive组合能力。
- **把全部build integration推迟到Book 13**：Book 10无法真实编译stdlib package DAG，只能继续依赖测试harness。
- **在Book 14补工具链功能**：Book 14要求feature-complete RC，不应一边新增module/CLI feature一边签发性能与发布结论。
- **新增第15卷**：现有Book 13已经位于所有source provider完成之后，且本来就拥有真实project/module/workflow closure，新增卷会重复职责。

## Acceptance condition

1. Book 09 `CAPABILITY-GAPS.md`逐项登记component、remediation和Book 13 owner；
2. Book 09实施计划新增阻断性local-build remediation slice和schema v2 gate；
3. Book 10前置条件只消费consumer manifest v2中的production capability；
4. Book 13章节与Exit Gate显式实现并验收全部移交项；
5. 路线图、书籍索引和quality profile不再声称Book 09 v1已完成production module/action build graph。
