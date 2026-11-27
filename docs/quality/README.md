# 质量门槛索引

本目录统一定义 corpus、environment、时长、seed、failure budget 和报告位置：

- [release-profile.md](release-profile.md)：二十三卷共同使用的最小验收 profile。
- [corpus/README.md](corpus/README.md)：各卷 machine-readable corpus 与冻结点。
- [environment/README.md](environment/README.md)：correctness/performance runner 的记录 schema。
- [`../performance/`](../performance/README.md)：Go head-to-head、零兼容税与 release performance gate。
- 运行结果写入不提交源码仓库的 `artifacts/quality/book-NN/`。

第 1 卷已经落地：tracked authority 为
[`config/quality/book-01-corpus.json`](../../config/quality/book-01-corpus.json)，执行入口为
[`utils/quality/run_book01.py`](../../utils/quality/run_book01.py)。它在
`artifacts/quality/book-01/` 保存 environment、corpus digest、baseline、三个 profile 的 JUnit/log、
聚合 test report 与 `book-01-final.json`。

第 2 卷 tracked authority 为
[`config/quality/book-02-corpus.json`](../../config/quality/book-02-corpus.json) 和
[`config/syntax/book-02-corpus-evidence.json`](../../config/syntax/book-02-corpus-evidence.json)，执行入口为
[`utils/quality/run_book02.py`](../../utils/quality/run_book02.py)。它在三个 profile 各精确执行 7 个
Book 2 test、18 个 Book 1 regression，并锁定 Go parser 差分与 fuzz 参数；最终聚合为
`artifacts/quality/book-02/book-02-final.json`。

第 3 卷 tracked authority 为
[`config/quality/book-03-corpus.json`](../../config/quality/book-03-corpus.json)、
[`config/semantics/go1.24.6-static-semantics-coverage.json`](../../config/semantics/go1.24.6-static-semantics-coverage.json)
和 [`config/quality/book-03-differential.json`](../../config/quality/book-03-differential.json)。执行入口
[`utils/quality/run_book03.py`](../../utils/quality/run_book03.py) 在三个 profile 各精确执行 21 个 Book 3 test、
7 个 Book 2 + 18 个 Book 1 regression、338 个 types 单元和 488 个 selected compile 类型错误单元；3,250 个
compile 文件均有 selected 或带理由 skipped 分类。最终聚合为 `artifacts/quality/book-03/book-03-final.json`。

第 4 卷 tracked authority 为
[`config/quality/book-04-corpus.json`](../../config/quality/book-04-corpus.json)、MIR runtime operation v1 与 generic
baseline schema。执行入口 [`utils/quality/run_book04.py`](../../utils/quality/run_book04.py) 在三个 profile 各精确执行
22 个 Book 4 test 和 46 个 Book 1—3 regression；保存 5-case Go/MIR O0/optimized differential、5-pass verifier、
interpreter 与 package-local generic baseline evidence，最终聚合为 `artifacts/quality/book-04/report.json`。

第 5 卷 tracked authority 为
[`config/quality/book-05-corpus.json`](../../config/quality/book-05-corpus.json)、Call ABI v0、LLVM lowering contract v0、
runtime declaration v0 与 conformance/report schema。执行入口
[`utils/quality/run_book05.py`](../../utils/quality/run_book05.py) 在三个 profile 各精确执行 23 个 Book 5 test 和
68 个 Book 1—4 regression；保存 x86-64 O0/default/O2 与 direct-call executable、AArch64 object/disassembly、
IR flag/ABI/DWARF/unwind inspection、Go 1.24.6 趋势 baseline，以及 integer/branch/direct-call 三个无分配
Lions/Go kernel 的独立 checksum oracle、零 heap/runtime path 审计和每 variant 30 个有效样本。无分配 raw report
按 profile 保存，强制标为 `trend-only` 且不产生 performance conclusion；最终聚合为
`artifacts/quality/book-05/report.json`。

第 6 卷 tracked authority 为
[`config/quality/book-06-corpus.json`](../../config/quality/book-06-corpus.json)、object/type/helper ABI v0 与
conformance/performance/report schema。执行入口
[`utils/quality/run_book06.py`](../../utils/quality/run_book06.py) 在三个 profile 各精确执行 22 个 Book 6 test 和
91 个 Book 1—5 regression；保存 230 项独立 producer/consumer ABI measurement、21 个 exact runtime symbol、
5 类 invalid-frame rejection，以及 string/slice/map/interface/closure/defer 六个 Lions/Go 1.24.6 同 checksum
trend-only baseline。最终聚合为 `artifacts/quality/book-06/report.json`。

第 7 卷 tracked authority 为
[`config/quality/book-07-corpus.json`](../../config/quality/book-07-corpus.json)、GC/stack candidate v0 与五类 report
schema。执行入口 [`utils/quality/run_book07.py`](../../utils/quality/run_book07.py) 在三个 profile 各精确执行 45 个
Book 7 test，并回归 Book 1—6；保存 2 safepoint/26 roots exact join、collector/copying-stack torture、三个
Lions/Go 1.24.6 同 checksum trend baseline 和 development smoke。详细不可降级条件见 [book-07-gate.md](book-07-gate.md)。
最终聚合为 `artifacts/quality/book-07/report.json`；当前 `book-07-final` 已记录三 profile、历史回归与零失败预算通过。
1 秒 CTest smoke 只证明 Book 7 开发 gate 的 harness 与 failure propagation，不能解释为上线稳定性证据；真实 elapsed 不少于
7200 秒的 Release soak 延后到 Book 23/pre-release，并在 scheduler/runtime 集成完成后执行。

第 8 卷 tracked authority 为
[`config/quality/book-08-corpus.json`](../../config/quality/book-08-corpus.json)、scheduler/runtime ABI v0 与六类 report schema。
执行入口 [`utils/quality/run_book08.py`](../../utils/quality/run_book08.py) 在三个 profile 各精确执行 37 个 Book 8 test，并各回归
Book 7 safepoint/stack integration 2/2；覆盖 128 G/4 M/P、wait/sync、channel/select + native stack relocation、timer/epoll/syscall、
256-client TCP echo、cooperative preemption/diagnostics 和六个 Go 1.24.6 same-semantics scheduler delta kernel。ADR-0026 批准 final
runner 继承 Book 5—7 Release performance evidence，并把完整 same-source 五类 checkpoint 的 readiness/正式比较分别移交 Book 10/11；迁移审计见
[`PERFORMANCE-GAP.md`](../books/08-concurrency-os-runtime/PERFORMANCE-GAP.md)。详细不可降级条件见
[book-08-gate.md](book-08-gate.md)。一秒 smoke 明确非 stage；final runner 必须对本次 Release build 自动采集不少于 300 秒且零错误的
`classification=stage` report，才允许 `artifacts/quality/book-08/report.json` 标为 `gating_passed=true`。原 14400 秒 profile 按
ADR-0027/0039 记录为 `deferred/book-23`，不能被 stage report 冒充，也不再阻塞 Book 08。
2026-08-27 schema/report v2 final 已重新采集 111/111 tests、6/6 Book 07 regressions 和 300.025 秒/38965 workload-run
stage evidence；`artifacts/quality/book-08/report.json` 为 `gating_passed=true`。

第9卷当前tracked authority为
[`config/quality/book-09-corpus-v2.json`](../../config/quality/book-09-corpus-v2.json)、schema v2 final report与
[`config/quality/book-09-book-10-consumer-v2.json`](../../config/quality/book-09-book-10-consumer-v2.json)。执行入口
[`utils/quality/run_book09.py`](../../utils/quality/run_book09.py) 在三个profile各精确执行39项，并在每棵树回归Book 01—08的195项；final runner另对
本次Release产物执行不少于300秒的incremental/cache/program stage。2026-08-28 v2 final evidence为117/117 Book 09、585/585历史回归、
300.036秒/6,258次build-run，S11 local cross-package/ABI invalidation与所有零失败预算通过；详细不可降级条件见
[book-09-gate.md](book-09-gate.md)。同日v1的105/105与300.023秒结果继续作为历史component/single-package evidence保留。
完整module/workspace/fetch-network/vendor/parallel/full CLI工程仍移交Book 22。

提高测试强度不需要 ADR；降低已锁定时长、seed、corpus、通过标准或 performance threshold 必须按章程重新审批。Book 08 与后卷的
时长迁移由 ADR-0027 批准；零 correctness/failure budget 未变。
