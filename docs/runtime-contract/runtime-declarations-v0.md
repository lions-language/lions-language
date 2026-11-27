<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Runtime Operation Machine Declarations v0

> 状态：`book-05-final` 已稳定 declaration/symbol shell；helper 行为与 frame layout 仍由第 6—8 卷稳定  
> 上游语义：[MIR Runtime Operations v1](mir-operations-v1.md)  
> 实现锚点：`codegen::production::RuntimeRegistry`

## 1. 为什么版本与 MIR 不相同

MIR operation v1 固定 target-independent semantic request、typed operands、effect 与 successor。machine declaration v0
固定 LLVM/object 层能链接的 symbol shell。两者版本独立：改变 helper symbol/frame layout 不应伪装成 MIR 语义变化，
改变 MIR effect/edge 也不能只替换 C symbol。

Book 5 的统一机器形状是：

```llvm
declare void @lions.rt.v0.<operation>(ptr %operation_frame)
declare i32  @lions.rt.v0.<operation>(ptr %operation_frame) ; status/case operation
```

唯一参数是 operation frame pointer。它避免在对象模型尚未完成时冻结 21 组 struct-by-value ABI。Book 6 为每个
operation 定义 frame 字段、offset、pointer bitmap 与 mock/runtime 双边实现；当前后端只接受一个 pointer operand，
结果 destination 尚未有 adapter 时 fail closed。

status 0 表示 normal；非 0 由 MIR edge contract 解释为 panic/status。`Select`/`RangeNext` 的非负值是 case index，
default/panic 仍由显式 edge table决定。不能把 status ABI 当作系统 exception/unwind。

## 2. Symbol registry

| MIR operation | machine symbol | result | 关键属性 |
| --- | --- | --- | --- |
| Allocate | `lions.rt.v0.allocate` | status | may panic/safepoint |
| TypedCopy | `lions.rt.v0.typed_copy` | void | read/write, nounwind |
| MapLookup | `lions.rt.v0.map_lookup` | status | may panic |
| MapInsert | `lions.rt.v0.map_insert` | status | read/write/may panic |
| MapIter | `lions.rt.v0.map_iter` | status | may panic |
| InterfaceBox | `lions.rt.v0.interface_box` | status | may panic/safepoint |
| InterfaceAssert | `lions.rt.v0.interface_assert` | status | may panic/safepoint |
| MakeClosure | `lions.rt.v0.make_closure` | status | may panic/safepoint |
| IndirectCall | `lions.rt.v0.indirect_call` | status | may panic/safepoint |
| RegisterDefer | `lions.rt.v0.register_defer` | status | may panic/safepoint |
| RunDefers | `lions.rt.v0.run_defers` | status | may panic/safepoint |
| BeginPanic | `lions.rt.v0.begin_panic` | status | panic transfer |
| Recover | `lions.rt.v0.recover` | void | read/write |
| Spawn | `lions.rt.v0.spawn` | status | launch/synchronize/safepoint |
| ChannelSend | `lions.rt.v0.channel_send` | status | block/synchronize/safepoint |
| ChannelReceive | `lions.rt.v0.channel_receive` | status | block/synchronize/safepoint |
| ChannelClose | `lions.rt.v0.channel_close` | status | block/synchronize/safepoint |
| Select | `lions.rt.v0.select` | status/case | block/synchronize/safepoint |
| SafepointPoll | `lions.rt.v0.safepoint_poll` | void | convergent safepoint marker |
| ForeignCall | `lions.rt.v0.foreign_call` | status | foreign/safepoint |
| RangeNext | `lions.rt.v0.range_next` | status/case | read/write |

实现中 status 由 `MayPanic`、`Select`、`RangeNext` 或 `ForeignCall` 推导；`ForeignCall` 固定返回 status，因此后续
具体 boundary 可按 MIR 的附加 `MayPanic` 选择是否建立 panic edge。registry 的 effect 必须等于
`requiredEffects(operation)` 下界，不能从 symbol 名反向猜测。

## 3. LLVM attribute 边界

- 没有 `MayPanic` 的 declaration 才能加 `nounwind`；
- `MaySafepoint`、`MayBlock` 或 `Synchronize` declaration 加 `convergent`；
- v0 不加 `readnone`、`readonly`、`willreturn`、`nocallback`、`nosync`、`speculatable`；
- operation frame pointer 不默认 `noalias`、`nonnull`、`dereferenceable` 或 `nocapture`；
- call 不能跨 effect edge 任意复制、合并或删除。

这些保守选择是语义底线，不是性能结论。增加 attribute 必须进入 lowering audit，并提供能拒绝错误承诺的 negative
case。

## 4. Safepoint 与 panic

`SafepointPoll` 是普通 versioned call 加 `convergent` marker；本卷不声称它已经拥有可消费 stack map。第 7 卷选择
statepoint/stackmap/custom metadata 并定义 root relocation 后，若机器签名变化则发布 declaration v1。

MIR `Panic` 在尚无 payload frame 时用 null operation-frame pointer 调 `begin_panic`，随后 `unreachable`。这只保证
object declaration 与 CFG shape；第 6 卷实现同步 payload/defer/recover status protocol，真实 stack unwind 与
traceback 由第 7—8 卷接管。null frame 不得出现在 production runtime 执行路径。

## 5. 双边验收

Book 5 conformance 要求：21 个 enum ordinal 与 21 个唯一 versioned symbol 一一对应，固定一个 pointer 参数，effect
逐项相等；safepoint lowering 的 IR 必须出现 `convergent` declaration，audit 计数必须为 1。第 6 卷加入 mock runtime
后，还必须由 compiler-generated caller 与 reference callee 双向测试 frame 字段和 status edge。

未知 symbol version、错误参数数量/类型、带 destination 但没有 adapter 的 operation 都在 object 发布前失败。
