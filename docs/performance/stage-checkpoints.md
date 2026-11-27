# 阶段性 Performance Checkpoint

> 状态：`v0.2-planning-draft`
> 决策：[ADR-0039](../adr/0039-twenty-three-volume-runtime-io-and-native-comparison-roadmap.md)、
> [ADR-0040](../adr/0040-authoritative-performance-runner-at-book23.md)、
> [ADR-0041](../adr/0041-twenty-four-volume-core-performance-optimization-roadmap.md)
> 目的：实现卷先关闭 correctness/readiness，独立比较卷关闭可重放 trend checkpoint，Book 24 签最终 Go/Lions 性能结论

## 一、分层时间线

| 时点 | 能回答什么 | 不能宣称什么 |
| --- | --- | --- |
| Book 5—6 | lowering、call/object、map/interface/defer 局部成本 | 完整 runtime 或应用性能 |
| Book 7 | allocation、GC、barrier、stack subsystem trend | scheduler-integrated 完整结论 |
| Book 8 | scheduler-runtime delta；继承 Book 5—7 evidence | same-source 完整 checkpoint |
| Book 10 | core correctness、same-source capsule readiness | Go/Lions 性能胜负 |
| Book 11 | slice/map/string、GC、scheduler、compiler/artifact 完整 trend checkpoint | 产品级 authoritative 结论与 network/file/cgo/asm/应用结论 |
| Book 12 | 关闭 Book 11 核心性能 review boundary | 独占机 authoritative 产品结论 |
| Book 13 | raw-network correctness/readiness | network 性能结论 |
| Book 14 | TCP/UDP/netpoll 完整 trend checkpoint | 产品级 authoritative 结论与 HTTP/TLS/file I/O 结论 |
| Book 15 | file/basic-I/O correctness/readiness | file 性能结论 |
| Book 16 | file/buffer/path workload 完整 trend checkpoint | 产品级 authoritative 结论与 service/database 结论 |
| Book 17 | cgo correctness/ABI/readiness | cgo 零税或胜负结论 |
| Book 18 | Go cgo/Lions cgo 完整 trend checkpoint | 产品级 authoritative 结论与 assembly/build-mode 结论 |
| Book 19 | assembly/directive/build-mode correctness | assembly 性能结论 |
| Book 20 | assembly/native/fallback 和 build-mode 完整 trend checkpoint | 产品级 authoritative 结论与完整 stdlib/生态结论 |
| Book 21—22 | service/data 与 long-tail stdlib correctness | 最终产品性能结论 |
| Book 23 | Tier-1 project correctness；冻结 RC corpus | v1 release claim |
| Book 24 | 同一 release candidate 的最终综合 gate | — |

ADR-0026 的历史 `scheduler-runtime-delta-v1` 仍有效，但完整 same-source core checkpoint 由 ADR-0039 移至 Book 11。
Book 8 的 same-semantics/C++ adapter 数据不得重标成 Book 11 same-source 数据。

## 二、实现卷与比较卷的交接合同

每个实现卷必须在看到性能结果前冻结：

- workload ID、source、input、operation count 和 independent checksum；
- Go/Lions production build command、binary/source digest 和 adapter boundary；
- required/secondary workload、warmup、sample count、timeout 和 failure budget；
- environment identity、CPU/NUMA/governor/turbo、filesystem/socket/provider profile；
- correctness、panic/failure path 和资源生命周期 evidence。

对应比较卷只能消费这些输入。若 correctness 或 schema 有缺陷，必须回填实现卷并产生新版本；不得在看到结果后换输入、
删慢 workload、减少 checksum 或将 failure 重标为 outlier。

## 三、五个独立比较卷

### Book 11：core runtime

Mandatory：slice/string、map、GC、scheduler 和 compiler/artifact。指标包括 ns/op、throughput、allocation、collector CPU、
pause p50/p95/p99/max、fairness、tail、RSS、binary size 和 build/startup cost。

### Book 12：core runtime optimization closure

Mandatory：冻结 Book 11 的 scheduler、map、warm build、slice、startup workload 与 correctness oracle；GC、clean build、binary size
作为回归护栏。共享主机只关闭 trend review boundary，最终权威重放仍属于 Book 24。

### Book 14：raw network

Mandatory：TCP connect/accept、short/long connection、stream、小包 latency、UDP、concurrency、netpoll/deadline。只使用
loopback/local controlled fixture；HTTP/TLS 排除，pure-Go DNS 单独分栏。

### Book 16：file I/O

Mandatory：sequential/random、buffered small I/O、copy、walk/stat、concurrent access。warm-cache、cold/controlled-cache、
durability/fsync 分栏；无法控制设备/cache 的样本只能 trend-only。

### Book 18：cgo

Mandatory：scalar/aggregate call、callback、foreign thread、pin/handle、blocking transition、batch transfer 和 libc provider。
同一 C fixture 同时由 Go cgo、Lions cgo 和适用的 Lions-native FFI 消费。

### Book 20：assembly/directive/build mode

Mandatory：call/frame、stackmap/unwind/preemption、mem/hash/math/crypto kernel、directive negative corpus 和 build-mode artifact。
先证明 object/ABI/metadata/observable behavior，再比较 assembly/native/fallback 成本。

## 四、统一采样与判定

1. correctness mismatch 使对应 workload 的全部性能结果无效。
2. Go/Lions 每个 sample pair 随机顺序，保存全部 raw sample，不静默删除 outlier。
3. 报告 paired median、10,000-resample bootstrap 95% CI、practical significance 和环境审计。
4. 共享 host 只能 `trend-only`；可用于完成中间比较卷的工程 checkpoint，但不得签 authoritative 性能结论。登记的
   exclusive runner 统一在 Book 24 对同一 release candidate 重放并签最终结论。
5. 无批准阈值时不发明 pass/fail；显著差距记录 hypothesis、profile、owner 和最晚关闭卷。
6. default/optimized/provider profile 分开，不能用单方额外 flag 或不同 provider 混合排名。
7. 文件 cache state、网络 socket/load、cgo libc、assembly CPU feature 都是结果 identity 的一部分。

## 五、报告位置

```text
artifacts/performance/book-05-codegen/
artifacts/performance/book-07-memory/
artifacts/performance/book-08-core-runtime/
artifacts/performance/book-11-core-runtime/
artifacts/performance/book-14-network/
artifacts/performance/book-16-file-io/
artifacts/performance/book-18-cgo/
artifacts/performance/book-20-assembly/
artifacts/performance/release-candidate/
```

Book 24 报告必须展示这些 checkpoint 的不可变时间序列，解释设计变化导致的移动，并列出尚未关闭的历史 regression；
它不能用最终 composite 隐藏某个子系统的退化。
