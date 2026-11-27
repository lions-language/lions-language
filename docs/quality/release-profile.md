# Lions Release Quality Profile

> 状态：`v0.13-planning`；Book 1—9 correctness/stage profile 已落地，Book 10—23 按 ADR-0039 重排，小时级可靠性统一后移到 Book 23

## 统一环境记录

每份 gate report 必须记录 Git commit、book tag、corpus SHA-256、target、LLVM/Lions/C++/Go/linker 版本、flags、OS/kernel、CPU/topology/microcode、memory、NUMA、governor/turbo、container digest、环境变量白名单、seed 和起止时间。缺项的 performance result 不具有 gating 效力。

初始 Linux x86-64 correctness host profile 可使用当前共享环境并限制 8 CPU/16 GiB；共享或无法证明 isolation 的 run 只作 correctness/trend。最终 performance gate 只能由 [`../performance/reference-machines/`](../performance/reference-machines/README.md) 登记的 exclusive runner 签发。

## 阶段稳定性与长期观察

按 ADR-0027/0039，适用的 runtime/application 实现卷阶段门统一为 300 秒；独立性能比较卷按冻结 sample protocol，
deterministic build/ABI matrix 不制造无意义长跑。小时级 profile 只在 Book 22 关闭、完整 compiler 同源端到端路径可用并冻结 Book 23 release candidate
后执行。Smoke、stage、prerelease 三类报告不可改名、累计时长或互相替代。

## 分卷最小工作量

| Gate | 固定最小工作量 | 通过标准 | 报告目录 |
| --- | --- | --- | --- |
| Book 1 | debug/release、ASan/UBSan；positive/negative/recovery；Go inventory 与 performance harness self-test | correctness 0 failure，inventory 可复验 | `artifacts/quality/book-01/` |
| Book 2 | 6035 production + 56 focused；lexer/parser 各累计 60 分钟、8 seeds structured fuzz；三 profile + Book 1 regression | crash/hang/OOB/unclassified diff/missing test 0 | `artifacts/quality/book-02/` |
| Book 3 | 三 profile；338/342 types 单元/文件；488 selected compile 类型错误；3,250 compile 文件分类；Book 1/2 regression | crash/timeout/unclassified diff/missing test 0 | `artifacts/quality/book-03/` |
| Book 4 | MIR corpus × reference/O0；每 pass verifier | semantic diff/verifier failure 0 | `artifacts/quality/book-04/` |
| Book 5 | x86-64 O0/O2；AArch64 layout/object；IR flag/ABI probe；3 个无分配 kernel × 2 variants × 30 valid samples | verifier/ABI/unexplained optimization diff 0；checksum diff 与 kernel heap/runtime path 0 | `artifacts/quality/book-05/` |
| Book 6 | object ABI 双边 × O0/O2；所有 error path；object performance baseline | ABI/semantic diff 0 | `artifacts/quality/book-06/` |
| Book 7 | tiny heap/forced GC/deep stack/root matrix deterministic torture；三 profile development smoke | UAF/missing-root/double-free/sanitizer error 0 | `artifacts/quality/book-07/` |
| Book 8 | 五个 Release workload 连续 300 秒，含 256 TCP clients/1 KiB counter+checksum、GC/stack/preemption；继承 Book 5—7 evidence；六个 scheduler delta kernel 各侧 30 samples | correctness/unclassified/missing delta workload 0；14400 秒 profile deferred to Book 23；same-source readiness 移交 Book 10、正式比较移交 Book 11 | `artifacts/quality/book-08/`、`artifacts/performance/book-08-core-runtime/` |
| Book 9 | v1 component regression全部保留；production local library→library→main/diamond；clean/warm/stable-ABI/ABI-change各10轮；missing/cycle/corruption | local package/source/init/program diff 0；reverse rebuild closure exact；R09-G01—G05 closed；v2前置通过 | `artifacts/quality/book-09/` |
| Book 10 | slice/map/string/interface、GC/stack、scheduler/channel/select；same-source capsule readiness | required capability/unclassified/correctness/sanitizer failure 0；不签性能结论 | `artifacts/quality/book-10/` |
| Book 11 | slice/map/GC/scheduler/compiler capsule randomized paired comparison | checksum/sample/environment missing 0；raw data与95% CI可重放 | `artifacts/performance/book-11-core-runtime/` |
| Book 12 | raw network inventory、TCP/UDP/Unix、pure-Go DNS、netpoll；300秒loopback stage | data loss/lost wakeup/leak/unclassified provider 0 | `artifacts/quality/book-12/` |
| Book 13 | TCP/UDP/connect/netpoll/network concurrency paired comparison | correctness/sample/environment missing 0；raw data与95% CI可重放 | `artifacts/performance/book-13-network/` |
| Book 14 | `io`/`io/fs`/`bufio`/file `os`/path；300秒file stage | corruption/truncation/leak/unclassified surface 0 | `artifacts/quality/book-14/` |
| Book 15 | sequential/random/buffered/copy/walk file comparison，cache profile分栏 | checksum/cache-state/sample missing 0；raw data与95% CI可重放 | `artifacts/performance/book-15-file-io/` |
| Book 16 | cgo inventory、Clang ABI、external libs；callback/foreign thread 300秒stage | compatibility/runtime/sanitizer failure 0；14400秒deferred to Book 23 | `artifacts/quality/book-16/` |
| Book 17 | 同一C fixture的Go cgo/Lions cgo行为、ABI和性能比较 | unclassified behavior/lifetime/sample 0 | `artifacts/quality/book-17/`、`artifacts/performance/book-17-cgo/` |
| Book 18 | `.s`/`.syso`/directive inventory；ABI/stack/unwind/preemption/build-mode matrix | unclassified item/metadata/runtime failure 0 | `artifacts/quality/book-18/` |
| Book 19 | assembly/native/fallback kernel和build-mode comparison | object/ABI/checksum/sample missing 0 | `artifacts/quality/book-19/`、`artifacts/performance/book-19-assembly/` |
| Book 20 | HTTP/TLS/JSON/encoding/SQL/common container；service apps各300秒 | API/provider/security/corruption/unclassified failure 0 | `artifacts/quality/book-20/` |
| Book 21 | fixed Go 1.24.6 remaining stdlib全量reconciliation | applicable API 100%，unclassified skip/missing test 0 | `artifacts/quality/book-21/` |
| Book 22 | R09 deferred工具链、workspace/MVS/vendor/offline/cache/CLI、Tier-1、3 services各300秒 | production composed；Tier-1 100%，unclassified skip/diff 0 | `artifacts/quality/book-22/` |
| Book 23 | feature-complete frozen RC；关闭deferred ledger；fuzz、integrated 24小时、default+optimized gate | correctness blocker 0，performance charter全通过 | `artifacts/quality/book-23/` |

TCP/HTTP load payload 必须携带 connection/request ID、monotonic counter 和 checksum；仅“连接未断开”不算通过。保存请求/响应/错误计数、p50/p95/p99、资源峰值、GC/scheduler trace 和 graceful-shutdown evidence。

## Failure budget 与 quarantine

- correctness、silent miscompile、crash、deadlock、data corruption、unclassified compatibility difference/skip 和 missing required test 的预算均为 0。
- performance 按 [`../performance/benchmark-manifest.yaml`](../performance/benchmark-manifest.yaml) 与已批准阈值版本判断；无隔离 baseline 时只能记录趋势。
- flaky test 不能通过自动重跑洗掉。quarantine 必须记录 owner、first failure、seed、复现率、影响 gate 和 deadline；blocker/correctness/Tier-1 test 不得 quarantine 后发布。
- AArch64 无 runner 时仅允许 object/relocation/disassembly smoke，并在 support matrix 降级。
