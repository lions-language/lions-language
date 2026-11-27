# Lions Performance 章程

> 状态：`v0.1-threshold-draft`  
> 基线：Go 1.24.6 / Linux x86-64  
> 最终 owner：第 23 卷

## 两个不同目标

### 1. 零额外兼容税

cgo、Go assembly、directive 或 Go manifest 兼容输入与等价 Lions-native 输入，必须在 canonical MIR/runtime operation/ABI 层汇合。通过条件二选一：

1. compiler 证明 canonical MIR/LLVM IR 或最终 machine call path 相同；
2. paired benchmark 的 Lions-compatible/Lions-native 性能比值 95% confidence interval 下界不低于 0.99。

C ABI、pinning/root、scheduler foreign transition、callback/thread attach 等不可消除语义成本在两侧都保留，不计为兼容税。

### 2. 整体超过 Go

production v1 的主张不是“每一项都赢”，而是同一 correctness-valid real-application suite 的 primary composite 显著超过固定 Go，同时 tail latency、memory 和 Tier-1 regression 受约束。

## 在最终发布前必须有阶段结论

性能不是第 23 卷才第一次运行的验收项目。第 5—7 卷建立 codegen/object/GC subsystem baseline；ADR-0026 规定第 8 卷继承这些
evidence 并发布六 kernel `scheduler-runtime-delta-v1`。ADR-0039 进一步规定第 10 卷只交付 core readiness，第 11 卷发布完整
same-source core checkpoint，第 13/15/17/19 卷分别发布 network/file/cgo/assembly 对比。阶段卷都不要求已整体胜过 Go，
但 corpus/correctness/report 必须完整，架构级 gap 必须分类和处置。第 22 卷冻结生态/RC corpus，第 23 卷才签发 production claim。
具体范围见 [`stage-checkpoints.md`](stage-checkpoints.md)。

最终发布候选必须满足：

- primary real-app composite throughput ratio `Lions/Go` 的 95% CI 下界 `>= 1.10`；
- matched throughput 的 p99 latency ratio `Lions/Go <= 1.05`，且至少一个 primary service `<= 0.90`；
- peak RSS ratio `Lions/Go <= 1.10`；
- 任一 Tier-1 primary metric 不得出现统计显著且超过 5% 的回归；
- startup 或 binary size regression 超过 15% 时必须进入 blocker review，只有批准的、带用户价值证据的豁免才可关闭；
- compiler wall time、compiler peak RSS、binary size、startup 必须完整报告，即使不参与 composite。

首轮可信 baseline 完成后，以 ADR 固定具体 aggregation/weight 与阈值版本。任何降低都需要重批 language charter；提高阈值只需普通 performance ADR 和 overlap run。

## 公平性

- 同 source revision、functional input、external dependency、hardware、OS、link mode 与 service load shape。
- `default`：官方 `go build` 默认 production flags 对比 `lion build` 默认 production flags。
- `optimized`：Go PGO 对比 Lions PGO + ThinLTO；使用同一 training workload 与 budget。
- 禁止只为一方 patch source、关闭 correctness check、使用不同算法/响应内容或隐藏失败样本。
- correctness/output/checksum 不一致时，该 performance result 无效。

## Benchmark 层次

1. language/codegen micro：定位 lowering/optimization。
2. object/allocation/GC：定位 memory subsystem。
3. scheduler/channel/timer/netpoll：定位 concurrency/runtime。
4. compatibility path：证明零额外兼容税。
5. real application：决定整体超越 Go 的主要结论。
6. compiler/toolchain：build time/RSS/cache/scalability、binary size/startup。

microbenchmark 不能替代 real-application gate；real application 也不能替代 subsystem regression diagnosis。

## 禁止做法

- 看到结果后替换 primary workload/input/weight。
- 只报告最佳样本、截断失败 run 或用自动重跑洗掉 regression。
- 混合 shared-host 趋势数据与 isolated release data。
- 用几何平均掩盖 Tier-1 单项超过允许范围的回归。
- 将编译期兼容 wrapper 的 runtime 成本解释为“兼容必须如此”，却不提供 native 对照。
