# ADR-0003：分阶段性能证据，而不是发布前一次性测试

> 状态：Accepted  
> 日期：2026-08-20  
> 决策范围：benchmark lifecycle、Go comparison、stage report、release gate

## Context

如果等完整 stdlib 和 toolchain 完成后才第一次与 Go 对比，call ABI、object layout、escape、GC、stack 或 scheduler 的性能问题已经被大量上层代码依赖，修复会演变为系统迁移。另一方面，早期 microbenchmark 不能代表完整应用，也不能提前支撑“超过 Go”的发布声明。

## Decision

1. 第 1 卷建立 runner/environment/command/raw-data schema 和 pinned Go 1.24.6 baseline protocol。
2. 第 5 卷记录 codegen/call/artifact，第 7 卷记录 allocation/GC/stack subsystem baseline。
3. 第 8 卷发布首个正式 `book-08-core-runtime` Go 对比。Mandatory suite 覆盖 language/codegen、object model、GC/stack、goroutine/channel/select/synchronization/timer 和 compiler/artifact。
4. 第 8 卷完整 stdlib 尚未存在时，使用相同 Go-compatible kernel source 与热循环外的 `benchabi` adapter；adapter overhead 必须低于 1%，correctness 由 checksum/state invariant 验证。
5. 第 8 卷不强制 Lions 整体胜过 Go；correctness/report completeness 是硬门槛，越过 subsystem threshold 的 regression 必须有 root cause、owner、ADR/issue 和关闭卷。架构 blocker 在进入第 9 卷前决定修复或迁移。
6. 第 10 卷发布 stdlib preview，第 11—12 卷验证 compatibility-vs-native zero tax，第 13 卷发布生态 preview 并在最终测量前冻结 RC workload/weight。
7. 只有第 14 卷可以对同一 release candidate、隔离 reference runner、default/optimized profile 签发 production performance claim。
8. 所有阶段与最终报告保存 raw sample、95% confidence interval、environment、command、binary digest、correctness result 和 invalid/excluded sample。

## Consequences

正面结果：

- 架构级性能问题能在 stdlib/FFI/生态扩大依赖前暴露。
- 最终报告可以展示性能演进，而不是只给一个不可解释的数字。
- 阶段结果和 production claim 的证据强度不会混淆。
- 零兼容税可以在 cgo/asm 刚接入时立即验证。

必须承担的成本：

- 需要长期维护 benchmark corpus、reference Go artifact 和 runner schema。
- 第 8 卷必须设计/校准 `benchabi`，不能直接依赖尚未实现的 `testing/time/os`。
- ABI、GC 或 scheduler 修改需要持续回跑早期 core suite。

## Rejected Alternatives

- 第 14 卷才开始测：发现问题太晚。
- 每卷只跑临时 benchmark：无法形成可比较时间序列。
- 第 8 卷就要求整体超过 Go：stdlib、PGO 和真实应用尚未完成，结论范围错误。
- 使用不同 kernel 或把 adapter 放入热循环：comparison overhead 不可分离。

## Evidence

- [`../performance/stage-checkpoints.md`](../performance/stage-checkpoints.md)：分阶段范围与第 8 卷 capsule。
- [`../performance/methodology.md`](../performance/methodology.md)：runner、sampling、CI、correctness-first 方法。
- [`../performance/benchmark-manifest.yaml`](../performance/benchmark-manifest.yaml)：machine-readable checkpoint/release gate。
- Go `gc.Main` 的 timer/writebench 路径说明 compiler phase cost 本身可以成为持续工程数据，但 Lions 不复制其报告格式。

## Supersession Conditions

取消第 8 卷正式 checkpoint、改变最终 workload freeze 时机、允许无 raw data 的性能 claim，或降低 zero-compatibility-tax/release threshold，必须新增 superseding ADR，并说明如何避免选择性报告和晚期架构风险。
