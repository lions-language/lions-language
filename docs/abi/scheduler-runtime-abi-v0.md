<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Scheduler-integrated Runtime ABI v0

Book 08 冻结的 v0 是 Lions compiler/runtime 内部 ABI，不兼容 Go 私有 runtime ABI。记录布局由
`include/lions/Runtime/SchedulerABI.h` 的 `static_assert` 约束：G=96、M=48、P=48、WaitNode=48 bytes；所有 record 含 version/size，reserved 必须为 0。

稳定语义包括 G/M/P 状态与 reciprocal ownership、single queue membership、wait node prepare/commit/wake/cancel/consume、roots-first syscall handoff、
cooperative safe-poll preemption、Linux x86-64 context 保存集合，以及 downward stack relocation 对 context/frame/external payload 的同步修正。

v0 不承诺 C++ class layout、container/lock、symbol mangling、Go `gobuf/sudog` layout 或 lock-free queue。Async preemption 为 cooperative-only；
Windows/Darwin unsupported。改变 record、状态可观察点、stack/root discipline 或 wake publication 必须升版并回归 Book 7/8。
