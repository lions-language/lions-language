<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0023：Versioned Runtime Declaration 与 Convergent Safepoint Marker

> 状态：Accepted  
> 日期：2026-08-26  
> 决策范围：Book 5 MIR runtime operation v1 → machine declaration v0  
> 后置决策：Book 6 operation frame、Book 7 stack-map ABI、Book 8 scheduler integration

## Context

Book 4 的 MIR runtime operation v1 已固定 operation identity、typed value、effect 与 edge，但故意不冻结 machine
symbol/signature。若 Book 5 各 lowering 分支临时发明 helper，compiler 与 runtime 会在 allocation、panic、channel、
safepoint 等路径产生不可审计的 ABI 漂移。

LLVM statepoint、stackmap intrinsic 和普通 marker call 各有代价。本卷还没有 moving GC、root relocation 或 scheduler
consumer，因此不能把实验 marker 宣称为完整 safepoint ABI；同时也不能把可能 block/synchronize 的 call 标为
`readnone/speculatable` 让 optimizer 移动或删除。

## Decision

1. 建立独立于 MIR version 的 [runtime machine declaration v0](../runtime-contract/runtime-declarations-v0.md)。
2. 21 个 `RuntimeOp` 各有唯一 `lions.rt.v0.*` symbol；共同机器参数是一个 opaque operation-frame pointer，返回
   `void` 或 i32 status/case。
3. registry 从 `requiredEffects` 取得 effect，不从 symbol/name 反推；未知 ordinal/version fail closed。
4. `MaySafepoint`、`MayBlock` 或 `Synchronize` declaration 使用 LLVM `convergent`；无 `MayPanic` declaration 才添加
   `nounwind`，其余 memory/capture attribute 均不猜测。
5. `SafepointPoll` 在 Book 5 采用 versioned convergent marker call；每次 lowering 进入 `LoweringAudit`。
6. v0 不冻结 operation-frame 字段与 GC stack-map binary layout。Book 6 提供 frame 双边 mock，Book 7 比较
   statepoint/stackmap/custom metadata 并以新 ADR 固定可消费协议。
7. 没有 result adapter 的 runtime destination、非 pointer frame 或错误参数数量在 LLVM module 发布前拒绝。

## Consequences

- compiler/runtime helper 命名和基本 control result 有单一 registry，不会散落在 codegen branch；
- safepoint marker 在 optimizer 中保留控制意义，但当前只证明 declaration/object 可行性，不声称 GC 已安全；
- opaque frame 推迟复杂对象布局冻结，同时要求第 6 卷显式完成 producer/consumer 双边测试；
- 更换 marker 为 statepoint 或改变 frame signature 时必须提升 declaration version，不能静默替换 symbol 含义。

## Acceptance condition

状态升为 Accepted 需要 Book 5 gate 证明：21 项 registry/schema 一致；safepoint IR/object 含 versioned convergent
declaration；O0/O2 后 marker/audit 符合 contract；AArch64 object 可生成；negative tests 拒绝错误 frame 和未实现
destination adapter。stack-map consumer 的正确性不属于本 ADR 的 Accepted 含义。
