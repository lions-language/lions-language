<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Current Execution Context 与 Language Frame Provider ABI v1

> 状态：Book 10 G10-024 production panic/defer/recover 纵切已闭合；channel `close`、traceback 文本和
> fatal-runtime panic 仍由各自 capability 追踪
> 实现锚点：`ExecutionContextABI.h`、`LanguageFrameABI.h`、`Control.cpp`、
> `ProductionBackend.cpp`

## 1. 设计对齐

Go 1.24.6 用 `_defer.sp/pc`、`_panic.sp/retpc`、`gorecover` 的 top-level deferred-call
argument pointer和 `recovery` 的 return epilogue跳转维持逐帧语义。Lions不复制物理SP/PC或非局部跳转，
而为每个受管语言帧分配由当前 `ExecutionContext` 拥有的单调token：正常返回只执行本token的defer；panic
按frame stack向外执行；direct recover记录owner token；普通call返回后的checkpoint只允许中间帧继续向上返回，
owner帧从named-result storage进入return epilogue。可观察的LIFO、directness、skip-after-panic和named-result
行为与Go对齐。

## 2. Current execution context

`lions.rt.v1.current_execution_context(ptr frame) -> status`消费40-byte `CurrentFrameV1`。bootstrap host thread
从所选Runtime延迟取得稳定context，Book 8 scheduler激活的goroutine返回其独占context和非零G id。同一个context
可以顺序迁移host thread，但不能并发激活；跨Runtime、嵌套激活、错误G id和未知frame字段全部拒绝。

## 3. Language frame records

所有frame共享32-byte header：version、exact size、Runtime、非空ExecutionContext、flags和reserved。v1固定：

| Provider | Record | Size | Result/作用 |
| --- | --- | ---: | --- |
| `enter_language_frame` | `EnterFrameV1` | 40 | 返回唯一非零token并压栈 |
| `leave_language_frame` | `TokenFrameV1` | 40 | 只允许无剩余defer的top token出栈 |
| `register_frame_defer` | `RegisterDeferFrameV1` | 56 | 将Runtime-owned closure绑定到top token |
| `run_frame_defers` | `TokenFrameV1` | 40 | 正常返回时只执行该token的LIFO链 |
| `begin_frame_panic` | `BeginPanicFrameV1` | 64 | 携带`EmptyInterface` payload并返回recovery owner |
| `language_frame_checkpoint` | `CheckpointFrameV1` | 48 | 返回Continue、Unwind或RecoveryOwner |

错序leave、跨context token、悬空/零token、重复run/leave、未知version/size/flag和缺失result pointer都fail
closed。`panic(nil)`在compiler侧物化nil empty interface，Runtime再规范化为非nil `PanicNilError` payload。

## 4. Recover directness 与nested panic

Runtime只把private `DeferInvocation` capability交给正在执行的最外层deferred function。compiler在普通direct
call边界save/clear/restore该capability，因此defer外、normal defer和deferred function调用的普通helper都观察到
nil recover。nested panic replacement和recover后repanic使用同一panic stack；内层panic可以取代外层pending
panic，但每个owner frame的剩余defer仍exactly-once。

## 5. 证据与边界

`stdlib.execution-context-provider-abi-v1`与`stdlib.language-frame-provider-abi-v1`固定layout、ownership和invalid
mutation。`stdlib.panic-production-probe`、`stdlib.defer-production-probe`和
`stdlib.frame-unwind-production-probe`从Go源码生成HIR/MIR/ELF并link-run，覆盖payload boxing、跨三帧recover、
normal nested return、nested replacement、recover/repanic、`panic(nil)`、named result和跨帧unrecovered terminal，
且object无`ud2`。

该ABI不定义traceback字符串、source-PC编码、fatal runtime panic或channel close。它也不把Book 6 Operation ABI v0
原地扩容；v0继续作为冻结回归，production逐帧路径使用独立v1 symbols。
