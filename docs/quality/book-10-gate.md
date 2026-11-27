# Book 10 Quality Gate：内置数据结构与核心运行时

> 状态：v2修复门禁；`book-10-final` 只由严格报告与可重建源码快照签发
> 范围：[Book 10 SCOPE](../books/10-builtins-core-runtime/SCOPE.md)
> 决策：[ADR-0039](../adr/0039-twenty-three-volume-runtime-io-and-native-comparison-roadmap.md)

## 当前入口状态

`config/quality/book-10-corpus.json` 为 schema v2，completion authority 是
`book-10-capability-scope-v1`：23 项 required capability、4 个 Book 11 workload、345 个 package owner 与 452 条
Book 16/18 provider route 全部显式分类，unclassified 为 0。authority 当前状态为 `final-ready`，23/23 capability
closed、4/4 workload frozen；required evidence 精确集合为 72 项，planned/active stage test 均为 26 项。

正式入口为`python3 -B utils/quality/run_book10.py --jobs 8`。Debug、Release、Sanitize必须各72/72，Book 1—9在三
profile下必须各234/234；correctness mismatch、sanitizer error、missing workload、unclassified capability和
nondeterministic artifact均为0。每个profile先对core capsule执行一次额外replay并要求完整报告byte-exact；Release
stability再至少运行300秒，重复执行core capsule、Book 7 concurrent GC stress与Book 8 conformance，并要求完整
artifact identity只有一个变体。

四个 same-source capsule 的 Go/Lions checksum 为 slice `257923704`、map `294155693`、GC
`599423733`、scheduler `446496`。共同source SHA-256是
`6f7dd50d4b8220c2fec04c309e68274285d5c7d0125959a8a6e6fe6ab65efd65`；GC workload明确冻结deep/churn/steady/
dense/large五类输入。最终`artifacts/quality/book-10/report.json`必须通过`book-10-final-report-v2`，并记录
source snapshot、23项capability、4项workload、deferred owner ledger和三profile artifact identity。
源码快照不只校验zip外层digest；archive成员集合、path/kind/mode/size和逐文件SHA-256也必须与manifest精确一致。

旧 `book-10-priority-scope-v1` 仍可由 generator byte-exact 重建，但状态锁为
`superseded-planning-input/adr-0039`、`book_10_final_authority=false`，不会重新进入完成量词。已有的 encoding、
container/list 与 coverage 纵切继续作为 later-book evidence 保留；它们未被用于扩大或替代 72 项 Book 10 final set。

## 新 Gate 量词

Book 10 不按 stdlib package/API 数量完成，而按以下 capability/workload closure：

| 组 | 必需证据 |
| --- | --- |
| builtin/data | array/slice/map/string/interface，len/cap/make/new/append/copy/delete/clear/close |
| memory | allocation、root、typed-copy/barrier、GC、stack map/growth |
| concurrency | goroutine、run queue、channel/select、mutex/atomic、preemption |
| failure | zero value、nil、bounds、overflow、panic/provider status、concurrent misuse |
| capsule | slice/map/GC/scheduler same-source input、checksum、environment 和 raw schema readiness |

完整 Go 1.24.6 stdlib inventory 继续检查“每项有目标卷且未分类为 0”，但只有上表 capability 阻塞 Book 10。网络、
文件、cgo、assembly、service/data 和 long-tail 分别归 Book 12、14、16、18、20、21。

## 必需测试族

1. Scope/schema mutation：旧 92/253 scope 或错误 owner 不能被新 runner 接受。
2. Sema/HIR/MIR/CodeGen：zero-value、builtin、slice/map/string/interface 和 aggregate projection。
3. Runtime 双边：descriptor/provider fingerprint、allocation/panic、map/hash、typed-copy/write barrier。
4. GC/stack：stack/global/heap roots、pointer density、growth/copy、forced collection 和 sanitizer。
5. Scheduler：spawn/ready/park、channel/select、contention、preemption、lost-wakeup/deadlock diagnostics。
6. Capsule readiness：Go/Lions production build、source/input/operation identity、checksum 和 deterministic replay。
7. Book 1—9 regression exact set。

计划测试不得提前进入 active/final exact set。已存在的 `encoding`、`container/list` 和 coverage probe 可继续运行，但必须
标记为 `opportunistic-later-book`，不能增加 Book 10 completion count。

## 报告 contract

新 `artifacts/quality/book-10/report.json` 至少包含：

- schema/report ID、commit、target、Go/LLVM/Lions versions 和 environment digest；
- required capability exact set、status、test/evidence digest、unclassified count；
- deferred item 的 target book 与 rerun set；
- Debug/Release/Sanitize 与 Book 1—9 regression summary；
- capsule source/input/checksum/binary identity 和 readiness；
- 三profile两次replay、Release长稳态的artifact variant与`nondeterministic_artifacts=0`；
- `performance_conclusion=false`，不得包含 Go/Lions 胜负字段；
- legacy scope/config digest 及 `superseded` migration status。

## Final Gate

- required capability missing/failure/unclassified 为 0；
- slice/map/string/interface normal/boundary/panic/GC/concurrent evidence 全通过；
- GC/root/barrier/stack 和 scheduler/channel/select deterministic stress 通过；
- 三 profile sanitizer report 为 0，Book 1—9 regression 为 0；
- Book 11 mandatory capsule 两侧 checksum 相同且 source/input/operation 完全锁定；
- later-book stdlib/provider owner 未分类为 0；
- old `book-10-core-final`、92/8,051 常量、CLI/JSON/file/raw-TCP app 不再参与通过判定；
- checker 对任一缺失、重复、未知状态、digest mismatch 或伪造 performance conclusion fail closed。
- final/core schema的28个嵌套缺失、digest、identity、replay与tag mutation全部被拒绝。

全部满足后才能设置 `gating_passed=true` 并签发 `book-10-final`。正式 performance conclusion 由 Book 11 独立报告。
