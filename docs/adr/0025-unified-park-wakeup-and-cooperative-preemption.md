<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR 0025: Unified Park/Wakeup and Cooperative Preemption

- Status: Accepted for Book 08
- Extended by: ADR-0028 assigns switchable full async preemption to Book 12 while preserving this cooperative fallback
- Decision: channel、select、sync、timer 和 netpoll 共用 versioned wait-node publication；syscall 用 roots-first P handoff；抢占只发生在显式 safe poll。
- Rationale: 与 Go 的状态/发布不变量对齐，同时避免在 compiler 没有 arbitrary-PC root map 前注入不安全 signal continuation。
- Consequences: 所有 blocking primitive 必须提供 condition unlock commit；stack payload 必须登记；async support 明确为 false。升级 async 时必须另立 ADR/ABI version。
