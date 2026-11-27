# Performance 评测方法

## 1. 先验证 correctness

每个 workload 先用 reference output、request counter/checksum、database state 或 test suite 验证结果。不同结果、错误率、丢请求或提前退出使整个 run 无效，不能纳入“更快”统计。

## 2. 固定构建 profile

| Profile | Go | Lions | 用途 |
| --- | --- | --- | --- |
| default | pinned Go 1.24.6 default production build | Lions default production build | 用户开箱体验 |
| optimized | Go PGO，固定 training profile | Lions PGO + ThinLTO，同 training workload/budget | 两方可用优化上限 |
| diagnostic | 明确关闭/开启单项 pass | 明确关闭/开启单项 pass | 定位，不参与 release composite |

保存完整 command、environment whitelist、toolchain/linker digest、binary hash 和 debug-symbol reference。双方使用相同 source、generated input、system library 与 link policy；不可避免差异必须在报告中列为 confounder。

## 3. Runner 控制

- Book 23 release run 使用登记 machine ID 与 exclusive cpuset，固定 NUMA node/memory policy；中间比较卷可用明确标注的
  shared-host `trend-only` series 完成工程 checkpoint。
- 记录 CPU model/microcode/topology、RAM、kernel/glibc、governor、turbo、SMT、frequency/thermal、container image 和 background-noise probe。
- load generator 与 system under test 分离 CPU；网络 benchmark 固定 topology/MTU/offload。
- 每次变更 machine/kernel/toolchain 前后执行 overlap baseline，不能把环境漂移当优化。

## 4. 采样顺序

- 先完成 warmup 和 steady-state 判定，不把 JIT 不适用作为省略 warmup 的理由；cache、CPU frequency、GC heap 都需稳定。
- A/B 使用随机且可重放的交错顺序，避免时间漂移偏向一方。
- microbenchmark 每个 binary/profile 至少 30 个有效样本；短 sample 应达到足够 iteration 使 timer noise 可忽略。
- real service 每个 binary/profile 至少 10 个独立 run；单次长度由 manifest 固定并包含 steady state。
- compiler benchmark至少 20 次 clean build 和 20 次 warm build；每轮恢复 manifest 指定 cache state。
- 不自动丢 outlier。硬件/系统异常样本必须保留并附排除理由、规则和审计记录。

## 5. 指标与统计

保存每个原始 sample。报告 median、mean、standard deviation、p50/p95/p99（适用时）、effect ratio、95% CI 和样本数。primary ratio 的方向必须固定：throughput 用 `Lions/Go`，latency/RSS/time/size 用 `Lions/Go`（越小越好）。

CI 方法与 implementation/version 写入报告；相关配对数据使用 paired bootstrap 或等价方法。统计显著不等于工程显著，release 同时应用 performance charter 的 practical threshold。

第 1 卷固定 `lions-descriptive-bootstrap-v1`：percentile 使用 R-7 linear interpolation，standard deviation 使用 sample definition，另报 median absolute deviation；median 95% CI 使用 10,000 次 percentile bootstrap。PRNG 是自带且版本化的 `xorshift64star-v1`，seed 由 plan seed 与 variant/metric label 派生，因此同一 raw sample 必须产生逐字段相同的 `analysis.json`。A/B effect 使用同一 pair 内 `numerator/denominator` ratio，再对 paired ratio 做同样的 median bootstrap；ratio 方向必须由 plan 明示。

composite 的 workload、weight、normalization 与缺失项策略在第 22 卷冻结。正确性无效项不能当作 missing 后重新归一化。

## 6. Compatibility-vs-native

优先比较 compiler dump：source normalization 后的 canonical MIR、runtime operation、call ABI、LLVM IR（剥离 source location/symbol spelling）与 object call path。若相同，记录 structural proof。若不同，建立 paired micro/service case，确保两侧具有相同语义成本，再应用 0.99 CI gate。

## 7. 分卷使用

- Book 1：实现 harness/schema、环境 preflight 和 Go baseline capture。
- Books 5—6：codegen/object micro baseline。
- Book 7：allocation/GC/stack。
- Book 8：按 ADR-0026 继承 Book 5—7 evidence，发布六 kernel `scheduler-runtime-delta-v1`；使用显式标注的 same-semantics adapter、30 个随机配对样本和 paired-bootstrap CI。
- Book 10：关闭相同 kernel source + calibrated `benchabi` 的 core correctness/readiness，不签性能结论。
- Book 11：执行 slice/map/string、GC、scheduler 与 compiler/artifact 的完整 core checkpoint。
- Book 9：local clean/warm build correctness；parallel/toolchain performance 延至 Book 22/23。
- Book 13：raw network；Book 15：file I/O；Book 17：cgo；Book 19：assembly/build mode。
- Books 17/19：分别签发 cgo 与 assembly/directive/build-mode compatibility-vs-native zero-tax。
- Book 22：correctness-qualified project corpus 与 release workload freeze。
- Book 23：同一 RC 的 default/optimized release run 与最终报告。

## 8. 复现命令契约

每份 report 必须给出：checkout/tag、工作目录、dependency restore、build command、runner preflight、benchmark command、raw-data path、analysis command 和 expected summary digest。无法由这些信息复算的表格不具有 gating 效力。

第 1 卷可直接执行：

```bash
python3 utils/performance/runner.py preflight \
  --plan config/performance/book-01-go-baseline.json \
  --output out/performance/book-01-preflight/environment.json
python3 utils/performance/runner.py capture \
  --plan config/performance/book-01-go-baseline.json \
  --output artifacts/performance/book-01-go-baseline
python3 utils/performance/analyze.py \
  --series artifacts/performance/book-01-go-baseline
python3 utils/performance/analyze.py \
  --series artifacts/performance/book-01-go-baseline --check
```

`capture` 要求 output 不存在或为空，防止覆盖历史 raw evidence。共享主机产生的 report 必须保留 `trend-only`，即使数值
看起来很好也不能提升为 authoritative performance claim；它可以在 correctness、sample、replay 和 disposition 全部闭包后
完成 Book 11/13/15/17/19 的工程 checkpoint。独占机最终重跑统一由 Book 23 完成。
