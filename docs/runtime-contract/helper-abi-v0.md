<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Core Runtime Helper ABI v0

> 状态：Book 6 已稳定 object-model operation frame；Book 7—8 operation 仍显式拒绝
> 实现锚点：`include/lions/Runtime/OperationABI.h`、`lib/Runtime/OperationABI.cpp`

## 1. 从 opaque pointer 到可检查 frame

Book 5 把 21 个 MIR runtime operation 固定为 `lions.rt.v0.*(ptr frame)` machine declaration，但没有解释 frame。
Book 6 用 `OperationFrameHeader` 和每类 payload record 关闭 compiler/runtime 双边契约：

```text
helper_version | frame_size | operation | reserved | runtime | operation payload...
```

调用入口先按 symbol 选择 expected operation，再检查 frame 非空、version、exact `sizeof(Frame)`、header operation
与 expected operation 相同，最后才读取 payload。任何失败返回 `InvalidOperationFrame`，不能在错误 version/size 下
猜字段。

## 2. Book 6 可执行 operation

| ordinal | operation | frame 的关键输入/输出 |
| ---: | --- | --- |
| 0 | `Allocate` | type/count -> result pointer |
| 1 | `TypedCopy` | type/destination/source |
| 2 | `MapLookup` | map/key -> value/found |
| 3 | `MapInsert` | map/key/value |
| 4 | `MapIter` | map/iterator -> key/value/valid |
| 5 | `InterfaceBox` | type/source -> empty interface |
| 6 | `InterfaceAssert` | interface/target/mode -> zero-initialized result/optional ok |
| 7 | `MakeClosure` | code/environment descriptor/value -> closure |
| 8 | `IndirectCall` | closure/arguments -> result |
| 9 | `RegisterDefer` | execution context/closure |
| 10 | `RunDefers` | execution context |
| 11 | `BeginPanic` | execution context/payload |
| 12 | `Recover` | direct defer invocation capability -> payload |

ordinal 18 的 `SafepointPoll` 只验证 `OpaqueFrame` 后返回 `Ok`，它是无 stack-map/无 GC 动作的 marker。ordinal
13—17、19—20（spawn、channel、select、foreign call、range-next）保留 Book 5 symbol 与 ordinal，但
`invokeOperation` 返回 `InvalidOperationFrame`。保留 symbol 是 link-time contract；拒绝执行是 capability contract；
空 safepoint marker 也不能描述成“GC 已支持”。

`InterfaceAssertFrame::mode` 只能是 `Panicking` 或 `CommaOk`：前者要求 `ok == nullptr`，失败返回
`TypeAssertion`；后者要求 non-null `ok`，nil/mismatch 返回 `Ok`、目标零值和 false。`RecoverFrame` 携带 private
`DeferInvocation*` 与 `invocation_version == 0`；旧的裸 `ExecutionContext*` frame 因 exact frame size 不同而被拒绝。

## 3. Symbol 与 status

所有 C entry 都使用精确的 `lions.rt.v0.<name>` asm label，`run_book06_conformance.py` 把 `nm` 解析为完整 symbol token，
要求 `lions.rt.v0.*` 集合与 21 个预期 symbol 精确相等；prefix/suffix 近似名不能顶替。返回值是 `abi::Status` 的
`int32` 表示；0 为 normal，非 0 由 MIR normal/panic/status edge 解释。
它不是 errno、C++ exception 或系统 unwind reason。

`TypedCopy`、`Recover` 和 `SafepointPoll` 的 C symbol 是 `void(ptr)`；wrapper 会调用返回 `Status` 的内部 dispatcher，
但按 machine declaration 丢弃 status。其他 helper 是 `i32(ptr)`。producer 必须按 `RuntimeRegistry` 的 declaration
适配结果，不能直接把内部 C++ method type 当作 source ABI。

## 4. Pointer 与 lifetime

frame 由 caller 拥有，只保证 helper 调用期间有效。helper 不保留 frame 地址。frame 中的 managed pointer、type
descriptor、closure environment 和 result destination 的 rooting 仍由第 7 卷规定；Book 6 测试使用同步调用且不发生
GC。`runtime == nullptr` 选择 process-wide `defaultRuntime()`，显式 Runtime pointer 则隔离 allocation/module state。

## 5. 失败与版本演进

以下情况必须在 payload dereference 前拒绝：null frame、未知 helper version、frame size 不等、operation mismatch。
payload 内的 null/invalid descriptor/bounds/unhashable 等由对应 Runtime API 返回细分 status。

新增 operation 可以占用新 ordinal 或发布 v1 symbol；改变既有 frame 的字段、offset、size 或 status 意义必须提升
`helper_abi_version`。只改变 helper 内部算法、且 frame 与 observable status 不变，不升级 ABI。

## 6. 验收入口

```bash
cmake --preset book-06-debug
cmake --build --preset book-06-debug --parallel 8
ctest --test-dir out/book-06-debug -R '^book06\.(chapter-17|conformance)$' --output-on-failure
```

chapter 17 既执行 compiler-shaped allocate/copy frame，也分别注入 null frame、错误 helper version、`frame_size`、
operation 与 reserved 字段，验证 payload dereference 前 fail-closed；conformance 再比较 230 项 independent ABI
measurement 并核对精确 exported symbol set。
