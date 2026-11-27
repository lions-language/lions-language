# Lions Performance 工程索引

本目录把“最终超越 Go”和“兼容转换零额外 runtime 税”变成可复验的 release contract，而不是选择性 benchmark 宣传。

- [performance-charter.md](performance-charter.md)：比较对象、release objective、硬门槛与禁止做法。
- [methodology.md](methodology.md)：runner、构建 profile、采样、统计和报告协议。
- [stage-checkpoints.md](stage-checkpoints.md)：第 5—19 卷的阶段评测，定义第 8 卷 scheduler delta、第 10 卷 readiness 与第 11/13/15/17/19 卷正式比较。
- [benchmark-manifest.yaml](benchmark-manifest.yaml)：machine-readable workload 层次、指标和门槛。
- [`../../config/performance/schemas/`](../../config/performance/schemas/)：plan、command、environment、raw sample、analysis、series 与 reference-machine JSON Schema。
- [`../../config/performance/book-01-go-baseline.json`](../../config/performance/book-01-go-baseline.json)：第 1 卷 pinned Go capture plan。
- [reference-machines/README.md](reference-machines/README.md)：可签发结果的机器登记规则。
- [thresholds/README.md](thresholds/README.md)：baseline 后冻结和调整阈值的流程。
- [baselines/go1.24.6/README.md](baselines/go1.24.6/README.md)：固定 Go baseline artifact 规则。
- [reports/README.md](reports/README.md)：raw data 与 release report layout。

第 1 卷建立 harness 和 Go baseline；第 5 卷先以 integer、branch、direct-call/multiple-return 三个无分配 kernel 建立
same-semantics、trend-only codegen baseline，第 6—7 卷添加 object/memory subsystem baseline；第 8 卷按 ADR-0026 发布
六 kernel scheduler-runtime delta；第 10 卷关闭 core readiness，第 11/13/15/17/19 卷分别发布 core/network/file/cgo/assembly
阶段报告；第 22 卷在看到最终 RC 结果前冻结 release corpus，第 23 卷在隔离 runner 上执行最终 gate。阶段报告不等于
production performance claim。

第 1 卷可执行入口是 `utils/performance/runner.py`、`utils/performance/analyze.py` 和 `utils/performance/self_test.py`。runner 不通过 shell 执行命令，只把 `commands.json` 中完整记录的环境映射传给子进程；analyzer 只从冻结 plan、correctness、command、binary、source ledger 和 raw sample 重算摘要。
