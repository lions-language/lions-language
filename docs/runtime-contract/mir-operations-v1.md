<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# MIR Runtime Operations v1

> 状态：`book-04-final` implemented semantic contract；不冻结 C symbol、机器 ABI 或 runtime 内部布局  
> 实现锚点：`mir::core::RuntimeOp`、`requiredEffects`、`Verifier::verify`、`RuntimeAdapter::invoke`

## 1. 契约边界

MIR runtime operation 是编译器向后续 runtime/backend 提出的 target-independent semantic request。v1 固定：

- `RuntimeOp` identity 与 `runtime_version == 1`；
- typed argument/result place；
- normal、panic、case/default successor；
- 不得弱化的 effect 下界；
- escape、ownership 与 safepoint root 分析如何消费该 operation。

v1 不固定 helper symbol、calling convention、argument struct layout、GC bitmap、channel/map 算法或 scheduler 实现。
第 5—8 卷可以选择实现，但不得靠 helper 名字重新猜 effect。未知 version 由 MIR verifier fail closed。

## 2. 共同表示

```text
Terminator::Runtime {
  runtime_op,
  runtime_version = 1,
  typed arguments,
  typed destinations,
  ordered edges,
  conservative effects,
  source_info,
}
```

可能 panic、block、safepoint 或改变 control 的请求只能是 terminator。普通 statement 的 `Rvalue` 不得隐藏
`MayPanic`、`MayBlock`、`MaySafepoint`、`Launch` 或 `Foreign`。`requiredEffects(RuntimeOp)` 返回固有效果下界，
verifier 接受更保守的附加 effect，但拒绝缺项。

## 3. v1 operation table

| `RuntimeOp` | 参数/结果语义 | mandatory effect 下界 | successor contract | 后续实现 owner |
| --- | --- | --- | --- | --- |
| `Allocate` | typed allocation -> managed pointer | `Allocate, MayPanic, MaySafepoint` | normal + panic | Book 6—7 |
| `TypedCopy` | typed source/destination copy | `Read, Write` | normal | Book 6—7 |
| `MapLookup` / `MapIter` | map/key/iterator state -> value/ok/state | `Read, MayPanic` | normal + panic | Book 6 |
| `MapInsert` | map/key/value update | `Read, Write, MayPanic` | normal + panic | Book 6 |
| `InterfaceBox` | concrete value -> interface pair | `Read, Write, MayPanic, MaySafepoint` | normal + panic | Book 6 |
| `InterfaceAssert` | interface/type -> value/ok or panic | `Read, Write, MayPanic, MaySafepoint` | normal + panic | Book 6 |
| `MakeClosure` | body identity + captures -> function value | `Read, Write, MayPanic, MaySafepoint` | normal + panic | Book 6 |
| `IndirectCall` | function value + prepared arguments -> results | `Read, Write, MayPanic, MaySafepoint` | normal + panic | Book 5—6 |
| `RegisterDefer` / `RunDefers` | prepared call/defer state | `Read, Write, MayPanic, MaySafepoint` | normal + panic | Book 6 |
| `BeginPanic` | payload -> active panic/cleanup transfer | `Read, Write, MayPanic` | panic/cleanup | Book 6 |
| `Recover` | active panic region -> payload/state | `Read, Write` | normal | Book 6 |
| `Spawn` | ownership-transferred prepared call | `Read, Write, Allocate, MayPanic, MaySafepoint, Launch, Synchronize` | normal + panic | Book 8 |
| `ChannelSend/Receive/Close` | channel/value/ok | `Read, Write, MayPanic, MayBlock, MaySafepoint, Synchronize` | normal + panic | Book 8 |
| `Select` | source-ordered prepared cases -> chosen/results | channel effect 下界 | case/default + panic | Book 8 |
| `SafepointPoll` | root-set poll request | `MaySafepoint` | normal | Book 7—8 |
| `ForeignCall` | typed foreign transition | `Read, Write, Foreign, MaySafepoint` | normal；额外 `MayPanic` 时必须有 panic edge | Book 11 |
| `RangeNext` | typed iterator state -> next values/ok | `Read, Write` | case/default | Book 6—8 |

`MakeClosure` 的 allocation 是可证明属性，不作为无条件下界；escape 结果若无法证明 non-escaping，placement 仍为 Heap。
`ForeignCall` 的 `MayPanic` 取决于具体 boundary contract，但 unknown foreign pointer argument 始终是 escape sink。

## 4. Ownership、escape 与 root

- `Spawn` normal edge 表示 prepared arguments ownership 已交给 runtime/new goroutine；pointer pointee 必须 Heap。
- `RegisterDefer` 保存 callee/arguments 至 cleanup；pointer argument 是 defer-record sink。
- `MakeClosure` capture、`InterfaceBox` payload 与 map/heap store 是 HeapVisible sink。
- `ForeignCall` 没有明确 noescape/pin contract 时是 foreign sink。
- 任一 HeapVisible sink 可达的 allocation 不得标为 moving-stack `Stack`；`EscapeAnalysis::verifyHeapToStack` 强制执行。
- `MaySafepoint`/`MayBlock` terminator 是 root-set candidate。live `Managed`、`Interior(base)`、
  `UnsafeUnknown` 与 symbolic `Aggregate` 分别生成明确 root kind；缺失 interior base 拒绝发布。

## 5. 验证与解释器

Book 4 对每个 operation family 至少覆盖 producer/verifier test。确定性 `RuntimeAdapter` 支持 zero-result operation、
allocation identity、injected select/range case；不支持的 runtime/OS 行为返回 `Unsupported`，不能伪装成功。

改变 operation 参数语义、edge、ownership 或 mandatory effect 需要新 version 与 superseding ADR。只改变 private helper
实现、symbol 或调度算法但不改变 observable contract，不升级 MIR operation version。
