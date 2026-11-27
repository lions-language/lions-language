<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0024：LLVM Stack Map + Lions Semantic Side Table

> 状态：Proposed  
> 日期：2026-08-27  
> 决策范围：Book 7 MIR root → object metadata → runtime consumer  
> 前置决策：ADR-0023 convergent safepoint marker

## Context

只保存 LLVM location 会丢失 MIR direct/interior/base 语义；只保存 Lions abstract root 又无法证明 optimizer/regalloc 后
pointer 实际位于哪里。statepoint 能表达 heap relocation，但 Book 7 的 moving heap 尚未形成稳定需求，并且第 8 卷的
scheduler/channel/syscall transition 还没有对 protocol 施压。

## Proposed decision

1. 保留 `lions.rt.v0.safepoint_poll` convergent marker，在其 callsite 生成
   `llvm.experimental.stackmap` physical record。
2. CodeGen 从已验证 MIR `LivenessResult::root_sets` 生成独立 `.lions.stackmaps` semantic side table。
3. 两侧用 stable nonzero `patchpoint_id` exact join；runtime 对未知 version、重复/缺失 ID、location/root 越界和缺失
   interior base 全部 fail closed。
4. compiler producer 与 runtime consumer 不建立组件依赖；双边 gate 比较 object bytes 和独立 parser 结果。
5. 该协议是 Book 7 candidate。第 8 卷验证 goroutine、channel wait node、syscall、async preemption 后才能 Accepted；
   若需要 statepoint relocation 或不同 PC convention，提升 version，不重释 v0。

## Consequences

- MIR semantic root 与 target physical location 都保留，可逐 safepoint 交叉核验；
- runtime parser 必须理解 LLVM StackMaps v3，并承担 target register/PC convention；
- v0 不声称支持 moving heap relocation；Book 7 copying stack 依靠显式 interior base 调整；
- object 多一个小型只读 side section，size/lookup 成本进入 Book 7 baseline。

## Acceptance condition

Book 7 必须先完成三 profile、历史回归与 development smoke gate：O0/O2 与 register-pressure object 均包含两类 section，
MIR/semantic/physical root difference 为 0，runtime parser negative corpus 全拒绝，deep-stack + forced-GC torture 无
missing root。即使这些条件满足，本 ADR 在第 8 卷真实 scheduler/channel/syscall/preemption 反向验证前仍保持 Proposed；
只有该边界也闭合或以新版替代 v0 后才能转为 Accepted。7200 秒长期 soak 是 Book 14/pre-release 条件，不作为尚未完成
编译器阶段的 Book 7 阻塞项。
