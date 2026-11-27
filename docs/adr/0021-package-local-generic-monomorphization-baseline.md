<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0021：包内泛型 Full Monomorphization Correctness Baseline

> 状态：Accepted  
> 日期：2026-08-26  
> 决策范围：Book 4 package-local generic instance identity与concrete MIR  
> 后置决策：Book 9跨package body/export metadata/code sharing；Book 14 code-size/performance threshold

## Context

Book 3已经检查type parameter、type set、inference与instantiation，但MIR必须选择如何表示`F[int]`。full
monomorphization、shape+dictionary与hybrid都能保持语言语义，却对MIR type、runtime dictionary、archive metadata、
symbol identity与code size产生不同约束。

Go 1.24.6 `cmd/compile/internal/noder/reader.go` 的`readerDict`、`callShaped`与`shapeSig`使用shape/dictionary；rustc
1.98.0-nightly `rustc_monomorphize/src/collector.rs` 收集concrete `MonoItem/Instance`。Lions当前还没有Book 9 archive、
exported generic body或runtime dictionary ABI，提前复制Go策略会冻结尚无证据的跨包格式。

## Decision

1. Book 4只承诺定义与实例化位于同一source package的generic correctness baseline。
2. 使用`InstanceKey {generic DefID, canonical concrete TypeID arguments, receiver arguments}` intern唯一
   package-local `InstanceID`；same key递归复用同一building body。
3. HIR保留generic definition；MIR build应用Book 3已记录的instance与substitution，产出不含type parameter/
   dictionary slot的concrete body。
4. constraint-dependent operator、conversion与selection必须绑定到Book 3 semantic candidate的concrete结果；不得重新
   进行不受约束的name lookup。
5. deterministic worklist收集transitive instance，三态检测普通递归；不断结构增长的instance chain触发有界resource
   diagnostic，不无限编译。
6. corpus记录InstanceKey、body count/MIR bytes/compile time与interpreter result。correctness differential不要求与Go
   产生相同symbol/shape数量。
7. 不冻结shape equivalence、dictionary layout、exported body encoding、COMDAT/linkonce、跨包dedup、code-size阈值或
   disk cache key。

## Consequences

- verifier、analysis、interpreter与Book 5 CodeGen只面对concrete MIR，correctness surface最小；
- code size可能偏大，但会形成可测baseline，而不是无数据地优化；
- imported generic的新instance暂时不是Book 4可执行范围，必须在Book 9补齐body/metadata；
- 未来采用shape/hybrid时必须证明与concrete baseline在语义、escape、root与performance上的关系。

## Acceptance Evidence

`book04.chapter-11` 生成 `book04-generic-baseline.json`：记录两个 concrete instance 的 stable symbol、MIR semantic
hash/bytes、interpreter result、same-key recursive reuse、显式 structural-growth resource limit 与测量时间。
`book04.mir-differential` 的 `generic-identity` case 在固定 Go 1.24.6、MIR O0 与 optimized 三条路径结果一致；
Debug/Release/Sanitize 三个 profile 均由 `utils/quality/run_book04.py` 强制校验报告 schema 与零差异。决策因此于
2026-08-26 Accepted。Book 9 若替换跨包策略，仍须新增 ADR 说明 metadata migration，不反向删除本卷 concrete
correctness oracle。
