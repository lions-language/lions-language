<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Linux x86-64 Scheduler Context Candidate v0

> 状态：Book 08 完成；context contract 已并入 `docs/abi/scheduler-runtime-abi-v0.md`  
> owner：`include/lions/Runtime/Context.h` 与 `lib/Runtime/Context.cpp`

## 保存集合

`NativeContext` 的前 80 bytes 是汇编直接消费的固定 candidate layout：

| Offset | Field | Contract |
| ---: | --- | --- |
| 0—40 | RBX、RBP、R12—R15 | System V AMD64 callee-saved general registers |
| 48 | RSP | continuation 恢复后的 stack pointer |
| 56 | RIP | continuation PC；恢复使用 indirect jump |
| 64 | initial argument | 只在新 context 首次进入时恢复到 RDI，后续 suspension 清零 |
| 72 | MXCSR | SSE floating-point control/status；upper reserved bits 必须为 0 |
| 76 | x87 control word | x87 floating-point control |
| 78 | reserved | 必须为 0 |

SysV caller-saved GPR、XMM register 和 condition flags 不跨普通 call 保证，因此不进入 context record。TLS 的 current G/M/P owner
不硬编码进汇编布局；Slice 2C 通过显式 `attachMachine`/`detachMachine` 和每次 switch 的 active execution 管理。

## 保存与恢复语义

`switchContext(from, to)` 保存 assembly caller 的隐式返回 continuation：`from.RSP = entry RSP + 8`，`from.RIP = [entry RSP]`。
恢复 `to` 后直接跳到 RIP，所以 context 再次被调度时表现为原来的 `switchContext` call 返回。调用期间 `from`、`to` 和初始
`ContextBootstrap` 地址必须稳定。

新栈向低地址生长，top 向下对齐到 16 bytes，并把初始 RSP 设为 `aligned_top - 8`，满足 SysV function-entry 的
`RSP % 16 == 8`。入口先经过内部 trampoline，再恰好调用一次 user entry；user entry 正常返回后进入 runtime return handler，
handler 不能返回。

## Worker、TLS 与 publication

- 一个 host thread 同时最多附着一个 M；一个 M 同时最多属于一个 host thread。附着要求 M 处于 Spinning、持有 P 且没有 current G，
  detach 只能发生在两个 activation 之间。
- G 执行期间 `currentMachineId/currentGoroutineId/currentProcessorId` 返回本次 activation 的 M/G/P；G 切回后，attached worker 的
  G identity 清零而 M/P identity 保留；detach 后三者全清零。
- 每个 M 有独占 execution claim。`run` 与低层 `dispatch/yield/park/finish` 不能并发驱动同一 M，也不能从非 owner host thread
  绕过该 claim。
- yield/park 的 native context、resume status、pending action、G/M record 与 run/wait queue publication 在同一 scheduler lock
  临界区提交。其他 worker 只能观察到完整的 Runnable/Waiting G，不能恢复半清理的 continuation。
- `runWorker` 是有界且非阻塞的驱动器：达到 activation budget 返回 `Ok`，run queue 为空返回 `Empty`。固定 seed 多 M/P stress 已验证
  shutdown、steal、migration 与 continuation 唯一性。

## Sanitizer fiber protocol

若 weak ASan fiber hooks 可用，每次离开 stack 前调用 `__sanitizer_start_switch_fiber`，在新 stack 开始执行或 suspended call
恢复后立即调用 `__sanitizer_finish_switch_fiber`。首次进入 trampoline 自身禁用 address instrumentation，避免 finish 之前访问
尚未登记的新栈；user entry 在 finish 之后正常接受 instrumentation。测试采样物理 RSP，而不是可能位于 ASan fake stack 的局部变量地址。

## Fail-closed 与当前边界

- null entry/return handler、短于 4096 bytes、address overflow、zero SP/PC、SP 越界/未对齐、MXCSR reserved bits、record reserved
  bits与 self-switch 全部拒绝。
- 当前只支持 Linux x86-64；其他 target 返回 `UnsupportedTarget`，不能静默退回 `ucontext` 或同线程函数调用模拟。
- Slice 2A 已验证两次双向恢复、callee-saved GPR、SP/PC、Release optimizer 和 ASan/UBSan fiber hooks。
- Slice 2C 已验证一个 suspended continuation 从 host thread 1/P1 被 host thread 2/P2 steal 后恢复，ASan fiber protocol 同样通过；
  这不等同于高并发 M:N stress，后者属于 2D。
- Book 07 的通用 `grow` 保留 prefix 模型；Book 08 新增 `growDownward` 复制 high-address live suffix，并由 scheduler 修正 RSP/RBP、frame chain、
  callee-saved stack identity 与 registered wait payload。channel-waiting G 强制 relocation 后已成功 wake/return，且 Book 7 stack gate 回归。
- Async signal injection 仍为 cooperative-only；任意 PC root identity 完成前不得把本 context layout 用作 signal trampoline。
