# Performance Report Layout

每次 run 写入不提交源码仓库的 `artifacts/performance/<series-id>/`：

```text
series.json           # series 状态、plan digest、classification、起止时间
plan.json             # 本次 run 冻结后的 benchmark plan
commands.json         # argv/cwd/timeout/完整子进程环境与 command digest
environment.json      # machine、OS、CPU/NUMA/frequency/noise 与 toolchain identity
workload-source.json  # source file ledger 与 tree digest
build.json            # build execution 与 binary binding
binaries.sha256       # executable digest
correctness.json      # output/checksum/request/error validation
schedule.json         # seed、算法、warmup 与 randomized A/B 顺序
raw/warmup/           # 保存但不聚合的 warmup
raw/measurement/      # 每个未聚合 sample，包括 stdout/stderr/exit/timestamp
analysis.json         # analysis version、统计、ratio/CI、raw/summary digest
report.md             # 人读结论、限制和 replay 命令
```

其中 plan、command、environment、raw sample、analysis 与 series 的公共 contract 位于 [`../../../config/performance/schemas/`](../../../config/performance/schemas/)；build、correctness、schedule 与 source ledger 是由 analyzer 同步严格验证的 series 内部记录。失败 sample 也必须先写入 raw record，标成 `valid: false` 并保留原因；当前第 1 卷策略会立即使 series 失败，不会自动补跑。`analysis.py --check` 不修改 artifact，只有当 source、binary、command、correctness、所有 raw sample 和已存摘要全部匹配时才返回成功。

阶段报告分别进入 `book-05-codegen/`、`book-07-memory/`、`book-08-core-runtime/`、`book-11-core-runtime/`、
`book-13-network/`、`book-15-file-io/`、`book-17-cgo/` 和 `book-19-assembly/`；最终 release report 位于
`artifacts/performance/release-candidate/`。最终报告必须展示阶段时间序列，并链接 compatibility report、source tag、
SBOM/provenance 和 benchmark manifest digest。所有报告同时列出胜出、持平、回归和无效 workload；不得只展示摘要 composite。
