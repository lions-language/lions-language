<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0028: Book 12 Switchable Async Preemption

- Status: Accepted
- Date: 2026-08-27
- Decision owner: project owner
- Extends: ADR-0025 的 Book 08 cooperative-only 支持等级
- Closes in: Book 12 implementation/ABI gate；Book 13 real-project validation；Book 14 release certification
- Superseded in part by: ADR-0039 moves implementation to Book 18, real-project validation to Book 22, and release certification to Book 23

## Context

Book 08 只允许在 compiler safe poll 上协作式抢占，因为当时不能为任意 PC 证明 register/stack root identity，也没有完整覆盖
Go assembly frame、signal trampoline、unwind、critical section 和 stack-copy window。把 signal context 强行改写为 continuation 会让 GC
观察半更新 frame，因此 `book-08-final` 正确地以 `cooperative-only` 关闭。

Book 12 是最后一个补齐 executable code/metadata source 的阶段：普通 compiler-generated frame、Go assembly、`PCDATA/FUNCDATA`、
stack map、unwind 和 preemption region 会在这里汇合。项目 owner 决定由 Book 12 实现 Linux x86-64 完整异步抢占，并要求该能力
可以在进程启动时开启或关闭。Go 1.24.6 的 `GODEBUG=asyncpreemptoff=1` 是禁用语义参考，但 Lions 不复制其私有配置布局。

## Decision

1. Book 12 拥有完整异步抢占的 implementation 和 ABI closure：任意可抢占 PC identity、register spill/root map、signal/alt-stack
   trampoline、resume PC、unwind、stack bound、critical/stack-copy deferral，以及 compiler-generated/Go-assembly frame 的双边验证。
2. Lions 提供启动时配置 `LIONS_ASYNC_PREEMPT=auto|on|off`：
   - `auto` 是默认值；在 target、kernel、runtime trampoline 和 module metadata 全部支持且启动自检通过时启用，否则使用 cooperative；
   - `on` 强制要求异步抢占；任一 capability/metadata 缺失时启动 fail closed，禁止静默降级；
   - `off` 禁止 signal injection，但保留 Book 08 的 cooperative safe-poll 抢占。
3. 配置在 runtime bootstrap 时解析并冻结。运行过程中不得动态切换，因为已安装的 signal handler、线程 alt stack、module metadata
   与正在保存/恢复的 context 不能安全地处于混合模式。Embedding API 与环境变量必须映射到同一个 immutable runtime option。
4. Runtime diagnostics/metrics 必须公开 requested mode、effective mode、target capability 和 fallback/failure reason；core dump/goroutine dump
   也要能辨认 async-preempt trampoline frame。
5. `off` 是受支持的长期运维/诊断模式，不是仅测试选项。Book 12 gate 必须同时验证 `on` 与 `off`：程序语义/checksum 相同；
   `on` 能抢占没有 cooperative poll 的受控 CPU loop；`off` 不产生 signal injection 且 cooperative progress 仍成立。
6. Book 13 使用真实 project/service 对两种模式做 correctness 和 latency differential；Book 14 在默认 `auto→on` 模式执行主
   prerelease/release profile，并对 `off` 模式执行完整 correctness/fallback matrix。任何模式的 silent miscompile、missing root、
   corrupt unwind、lost signal、deadlock 或无法解释的 semantic difference 预算均为 0。
7. Linux x86-64 以外 target 在各自 metadata/trampoline gate 完成前 `auto→off`；显式 `on` 必须拒绝启动，不得谎报支持。

## Consequences

- Book 08 的 evidence 和 ABI 支持等级不被改写；它仍准确记录当时的 cooperative-only 实现。
- Book 12 Exit Gate 不再只检查 assembly parser/metadata presence，而要证明 compiler、assembler、GC、scheduler 与 signal context 的
  任意 PC 闭环。
- 性能报告必须记录 effective mode。不得用 `off` 的吞吐与 `on` 的 latency 拼成同一个 profile，也不得用开关隐藏回归。
- 后续即使默认开启异步抢占，也必须持续维护和回归 cooperative fallback。

## Reversal condition

若某个平台无法提供可恢复 signal context 或完整 PC/root/unwind identity，该平台可以永久保持 `auto→off`，但必须在 target support
matrix 中明确记录。取消 Linux x86-64 `on` gate、删除 `off` fallback 或允许运行时动态切换都需要新的 ADR。
