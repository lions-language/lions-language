<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Defer、Panic 与 Recover Protocol v0

> 状态：Book 6 correctness-first 同步协议；不承诺 goroutine stack、系统 unwind 或 traceback 格式
> 实现锚点：`lib/Runtime/Control.cpp`、`ExecutionContext`、`Book06Test::chapter12`—`chapter14`

## 1. 为什么不用 C++ exception 代替

Go 的 panic 必须先执行当前 language frame 已登记的 defer，只有正在处理该 panic 的直接 deferred call 才能看到
recover payload。C++ exception 不能自然表达 registration-time argument capture、linked/open-coded 两种表示等价、
typed payload 与未来 goroutine stack。因此 v0 使用显式 `ExecutionContext` 保存 defer stack、active panic 和 recover
可见窗口，所有状态迁移通过 `abi::Status` 返回。

每次 runtime 调用 top-level deferred closure 时，会构造 private `DeferInvocation` capability 并作为隐藏 arguments
传入；`Runtime::recover` 只接受这个 capability。普通函数只得到自己的 source arguments，不能仅凭
`ExecutionContext` 在 deferred caller 的动态调用期间 recover。capability constructor 只对 `Runtime` 可见，compiler
lowering 也不得把它转发给普通 callee。

## 2. Linked defer 主路径

`registerDefer` 接收已经构造完成的 `Closure`。closure environment 在登记前由 `Runtime::makeClosure` 按 type
descriptor 复制，所以之后修改源变量不会改变已求值参数。context 以登记顺序保存 record，`runDefers` 从末尾弹出，
实现 LIFO。

```text
evaluate arguments -> copy closure environment -> push defer
normal return       -> pop/invoke until empty -> return Ok/first failure
```

nil code、invalid environment 或 native allocation failure 都在登记/构造时返回明确 status，不创建半条 defer。

## 3. Panic 与 recover 状态机

```text
idle --beginPanic(payload)--> active
active --invoke next defer--> recover-visible only during that direct call
recover-visible --recover--> payload + Recovered
Recovered --finish defer--> clear active panic, continue remaining defers
active + no recover + empty defer stack --> Panic
```

`recover` 在可见窗口外返回 `Ok` 和 nil interface；它不会泄露上一次 payload。direct defer 内成功 recover 返回
`Recovered`，`beginPanic` 将其规范化为成功停止传播，但仍继续弹出并执行更早登记的 defer。没有 recover 时，所有
defer 仍先运行，最终返回 `Panic`。
Book 6 不终止 process，也不打印 traceback；这些行为要与第 7—8 卷 stack/scheduler 集成后稳定。

## 4. Open-coded defer

`runOpenDefers(context, bits, slots, slot_count)` 将 bitset 视为已经登记的 slot 集合，从最高 set bit 向最低执行，
因此与 linked defer 的 LIFO 顺序一致。成功执行后清 bit；任何超出 slot table 的 bit 立即返回 `InvalidArgument`。

v0 只稳定这项 observable equivalence，不冻结 compiler 的 bit allocation、stack slot layout 或 unwind metadata。
若 open-coded path 遇到 panic，它仍必须进入同一个 `ExecutionContext` state machine，不能另建第二套 recover 规则。

## 5. 嵌套与当前边界

v0 测试覆盖 normal LIFO、unrecovered panic、capability-scoped direct recover、recover 后剩余 defer 的 exactly-once
执行、非 panic defer 中的 nil recover，以及 open/linked equivalence。
当前 `ExecutionContext` 是同步、单 language-frame kernel；它不覆盖多 frame traceback、nested panic replacement、fatal
runtime panic、goroutine migration 或 foreign unwind。调用方不能把这些未覆盖路径描述为 production Go 行为。

第 7 卷可以增加 root/stack metadata，第 8 卷可以把 context 归属到 goroutine，但不得改变 argument evaluation、LIFO、
recover visibility 和 unrecovered propagation 这四项语义。

## 6. 可复现实验

```bash
ctest --preset book-06-debug -R '^book06\.chapter-(12|13|14)$' --output-on-failure
```

对应断言位于 `tests/Runtime/Book06Test.cpp` 的 `chapter12`、`chapter13`、`chapter14`。最终 gate 在 Debug、Release、
ASan/UBSan 三个 profile 重复相同测试，避免只在一种 C++ optimization level 下成立。
