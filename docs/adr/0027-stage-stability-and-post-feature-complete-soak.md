<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0027: Stage Stability and Post-feature-complete Soak

- Status: Accepted
- Date: 2026-08-27
- Decision owner: project owner
- Supersedes: ADR-0026 decision 6 的 Book 08 时长门槛，以及路线图中 Book 10/11/13 的阶段性小时级 soak
- Superseded in part by: ADR-0039 moves the feature-freeze/prerelease owner from Book 14 to Book 23 and replaces the intermediate volume map

## Context

Book 07 已暴露过一次验证时序错误：在 compiler、scheduler、stdlib、cgo、assembly 和真实 project path 尚未闭合时，
对 subsystem harness 运行数小时，主要证明的是当前 C++/adapter harness 的重复稳定性，不能证明 Lions 编译器能够编译并执行
同源端到端程序，也不能代表 production release reliability。

Book 08 收尾时同样准备把五个 Release runtime harness 连续运行 14400 秒，并把它作为 `book-08-final` 的唯一剩余条件。
这会用很高的等待成本换取很窄的证据，同时延迟后续真正补齐 compiler path 的工作。另一方面，完全删除阶段稳定性检查也会让
crash、deadlock、lost wakeup、shutdown 和 sanitizer failure 过晚暴露。

项目 owner 因此决定：阶段实现保留 3—5 分钟稳定性门；小时级、跨 subsystem 的长期观察只在 compiler feature complete、
真实同源端到端 workload 可用并冻结 release candidate 后执行。

## Decision

1. 验证分为三个不可混写的层级：
   - deterministic correctness/stress：exact state、seed、corpus、差分和 sanitizer gate；
   - stage stability：适用的 Release workload 固定连续运行 300 秒，尽早发现重复执行下的稳定性错误；
   - prerelease soak：数小时或 24 小时的端到端长期观察，只属于 Book 14 feature-freeze/pre-release。
2. Book 08—13 的阶段 Exit Gate 不得要求小时级 soak。存在 runtime/application workload 的卷使用 300 秒 stage stability；
   Book 09/12 仍以 deterministic build/ABI matrix 为主，不为了形式统一制造无意义 sleep。
3. 原长期 profile 不删除，统一移交 Book 14：Book 07 GC/stack 7200 秒、Book 08 scheduler/TCP 14400 秒、Book 10 四个
   application 各 3600 秒、Book 11 cgo/foreign runtime 14400 秒、Book 13 三个 service 各 28800 秒，以及最终 integrated
   runtime/application 86400 秒。Book 14 可在同一冻结 RC 上并行或由 integrated profile 包含子 profile，但每项 workload、
   最小时长、counter/checksum 和零失败预算都必须可独立审计。
4. 长期 profile 开始前必须同时满足：Book 13 Exit Gate 通过；compiler/stdlib/cgo/assembly/build-mode source path feature complete；
   workload 由同一 source/input 经 Lions production driver 构建并真实执行；RC commit、corpus 与环境已冻结。纯 C++ Runtime harness
   不能签 prerelease reliability evidence。
5. 报告命名必须保留语义边界：不足 300 秒为 `smoke` 且 `gating_passed=false`；300 秒阶段证据为 `stage`；小时级证据为
   `prerelease`。Stage report 可以关闭当前 book，但不能改称 formal/prerelease/production evidence。
6. 该调整不放宽 correctness、silent miscompile、crash、deadlock、lost wakeup、data corruption、sanitizer error、missing workload
   或 unclassified difference 的零预算。性能的固定样本与趋势 checkpoint 也不属于 soak，不因本 ADR 删除。
7. Book 08 final runner 改为自己在本次 Release build 上采集 300 秒 stage stability，并把 14400 秒 profile 记录为 deferred to
   Book 14；不接受历史 4 小时报告替代本次 stage run。

## Consequences

- `book-NN-final` 表示该卷范围内的 implementation/correctness/stage-stability closure，不再暗示 production 长期可靠性已经证明。
- Book 10、11、13 能在短稳定性门通过后继续补齐 compiler surface；小时级等待不会阻塞功能闭合的关键路径。
- Book 14 承担更明确的 deferred reliability ledger，并且只有完整 compiler path 和冻结 RC 才能消费该 ledger。
- 旧 smoke、被中断的 soak 和 subsystem-only 长跑不会被追认或累计为 prerelease evidence。

## Reversal condition

如果后续某个阶段存在独立于完整 compiler path、且必须通过小时级观察才能安全继续的硬件/协议风险，应新增 ADR，说明为何
deterministic stress 与 300 秒 stage stability 不足，并限定 workload、时长和阻塞范围；不得静默恢复“每卷都长跑”的规则。
