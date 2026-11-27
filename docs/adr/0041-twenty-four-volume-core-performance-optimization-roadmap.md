<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0041：插入核心性能优化卷并扩展为二十四卷

- 状态：Accepted
- 日期：2026-09-02
- 替代范围：ADR-0039 的 Book 12—23 编号与 ADR-0040 的最终 Book 23 authority 时点
- 保留范围：ADR-0039 的实现卷/比较卷分层、ADR-0040 的 shared-host trend-only 与独占机最终签发原则

## 背景

Book 11 已经用冻结的 same-source workload 完成 7 组共享主机 trend checkpoint，共 360 个有效测量样本，
correctness mismatch、invalid sample 和 silent outlier deletion 均为 0。结果同时暴露出 scheduler、map、warm build、
slice 与 fresh-process startup 的显著差距；如果立即进入网络标准库，这些核心成本会继续污染后续网络、文件和服务 workload。

独占 reference runner 仍适合放在发布前最后一卷，但“等待独占机”不应阻止在共享主机上依据同一冻结协议定位并关闭
明显的工程差距。

## 决定

1. 在 Book 11 后插入 Book 12《核心运行时性能优化与差距闭包》。
2. 原 Book 12—23 整体顺延为 Book 13—24；production v1 与独占 reference runner 的最终签发 owner 改为 Book 24。
3. Book 12 只消费 Book 11 已冻结的 source、input、checksum、sample policy 和统计协议；不得为了得到更好数字删 workload、
   缩减 correctness oracle 或更换双方执行边界。
4. Book 12 的优化优先级固定为 scheduler、map、warm build、slice、startup。GC、clean build 和 binary size 是回归护栏，
   不是用来抵消慢项的加权分数。
5. 共享主机结果仍只标记 `trend-only`。Book 12 可以关闭阶段性差距和工程 trigger，但不能签 production 级性能胜负；
   Book 24 必须在独占 reference runner 上对冻结 release candidate 重放全部阶段 checkpoint。

## 2026-09-09 Addendum：Book 12 强目标校准

用户在实现过程中重新确认：Book 12 的优化目标不是只退出本 ADR 最初列出的严重差距 review boundary，也不是“追平 Go”，
而是在冻结的等价执行边界上让 Lions 的指定核心时间指标比 Go 1.24.6 快约30%。因此从本 addendum 起：

1. lower-is-better 的指定primary时间指标使用 `Lions / Go` paired median 95% CI上界
   `<= 1 / 1.30 = 0.7693`；scheduler throughput使用CI下界`>=1.30`。当前指定集合是scheduler/map/slice latency、
   warm-build wall/CPU/RSS与fresh-process startup wall；startup CPU/RSS、operation p99、allocation、binary size和GC/clean-build
   作为解释指标或回归护栏单独报告，不能抵消primary失败，也不强制低30%。
2. 下文`2.0`、`0.5`和`1.15`阈值保留为2026-09-02 charter的历史review boundary，只用于说明严重工程差距是否缩小，
   不再作为Book 12优化成功条件；不得把通过旧边界写成“强目标完成”。
3. correctness mismatch、invalid/excluded sample、重建/失效闭包错误或ABI/GC语义回归仍是硬失败。共享主机完整CI即使通过，
   也只能标记`trend-only`；Book 24必须在登记的独占reference runner上重放同一release candidate后才可签production胜负。
4. 扩展矩阵用于防止只优化单一路径。与冻结workload不等价的adapter、亚微秒固定成本case、full rebuild/full invalidation及
   secondary resource指标必须保留原始数据和disposition，但不能反向改写已经预先指定的primary workload或删除慢场景。

本 addendum 只校准判定口径，不修改Book 11冻结source、checksum、operation count、Go revision、采样数、随机配对顺序或
bootstrap方法。

## 2026-09-10 Addendum：compiler cost 与 runtime gain 分离

项目 owner 进一步明确：Lions 使用 LLVM，编译速度不要求与 Go 对齐；在不造成工程可用性失控的前提下，可以用更多编译时间
换取 production runtime 性能。2026-09-09 addendum 和 Book 12 已签出的 warm-build primary 保持历史有效，不重新计算或
重分类；本 addendum 只约束 Book 12 之后的新优化与 Book 24 release authority：

1. compiler wall/CPU/RSS 与 runtime/application throughput、latency 分栏报告，不进入“运行时超越 Go”的 primary composite，
   也不要求 compiler 对 Go 达成固定领先或持平比率；
2. 允许 compiler analysis、specialization、LLVM optimization、PGO/ThinLTO 增加编译成本，但必须在同源码 production binary
   上提供 correctness 有效、随机 paired、带置信区间的 runtime gain，并同时公开 compile、runtime、binary size、startup delta；
3. “允许更慢”受预冻结 usability budget 约束：Book 23 在看到 release-candidate 结果前，按 Tier-1 project 分别冻结 default
   与 optimized profile 的 clean/incremental wall 和 peak-RSS 绝对预算；Book 24 只按对应预算签发；
4. 超线性规模断崖、timeout、OOM、不可复现输出、错误 cache hit/invalidation 仍是 blocker，不能以 LLVM 固有成本豁免。

这种分离避免为了 compiler benchmark 排名撤回能显著改善最终程序的优化，同时防止以运行时收益为由接受不可使用的构建系统。

## Book 12 原始退出条件（已由2026-09-09 Addendum校准）

以下保留2026-09-02的历史review boundary；最终退出判定以addendum预先指定的30%强目标为准：

- scheduler 与 map 的 latency ratio 不再高于 `2.0`，scheduler throughput ratio 不低于 `0.5`；
- warm build 的 wall/CPU/RSS ratio 不再高于 `2.0`；
- slice latency ratio 不再高于 `2.0`；
- fresh-process startup ratio 不再高于 `1.15`；
- correctness mismatch、invalid sample、unclassified failure 均为 0；
- GC、clean build、binary size 的既有优势或近似持平状态若发生显著退化，必须有 root cause 与批准处置；
- 结论使用完整 paired sample、95% CI 和不可变 raw evidence，而不是单次本机计时。

## 编号迁移

| 原 owner | 新 owner |
| --- | --- |
| Book 12 raw network | Book 13 |
| Book 13 network comparison | Book 14 |
| Book 14 file/basic I/O | Book 15 |
| Book 15 file comparison | Book 16 |
| Book 16 cgo/Clang FFI | Book 17 |
| Book 17 cgo comparison | Book 18 |
| Book 18 assembly/directive/build mode | Book 19 |
| Book 19 assembly comparison | Book 20 |
| Book 20 service/data stdlib | Book 21 |
| Book 21 long-tail stdlib | Book 22 |
| Book 22 ecosystem/toolchain closure | Book 23 |
| Book 23 production/release/authority | Book 24 |

已经生成的历史 evidence 不因目录编号迁移而伪造重跑；live manifest、future owner、rerun set 与报告元数据改用新编号，
并显式链接本 ADR。Book 11 raw sample 内容和 workload digest 保持不变。

## 迁移与验证

- 新建 Book 12 计划、工作日志和性能证据目录；原后续书籍目录及内部链接整体顺延。
- 更新路线图、书籍索引、performance checkpoint、reference-runner owner 和 deferred reliability owner。
- 重新生成 Book 11 summary/report 元数据并运行 schema mutation、Debug/Release/Sanitize gate，证明只改变 owner，不改变 raw sample。
- 每个 Book 12 优化批次保存 before/after profile、受影响测试和冻结 workload replay；未达到退出条件时不得开始 Book 13。

## 后果

路线从二十三卷扩展为二十四卷。核心性能问题得到独立、可审计的修复窗口；网络及后续功能停止推进，直到 Book 12
退出。最终权威结论仍不会由共享开发主机代签。

## 2026-09-09 执行结果

Book 12最终7组series共`470/470`个有效measurement，addendum指定的8项primary全部以完整paired 95% CI通过；
Debug、Release、Sanitize跨层矩阵共`87/87`通过。GC/clean/binary护栏均有逐项结果与处置，0 correctness mismatch、
0 invalid、0 excluded。最终制品为
[`artifacts/performance/book-12-core-runtime-optimization/report.json`](../../artifacts/performance/book-12-core-runtime-optimization/report.json)，
summary SHA-256 `fe04631186c56f84c42ddb51232db4662fd93a7852ccc08fb48eb6d8c5f9dd67`。

据此Book 12签出`book-12-final`与`trend_closure_passed=true`；由于证据来自共享主机，仍保持
`performance_conclusion=false`。Book 24必须在登记的独占reference runner上重放同一冻结协议后才可签正式production结论。
