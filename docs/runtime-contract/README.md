# Compiler/Runtime Contract

> 状态：[MIR Runtime Operations v1](mir-operations-v1.md) 已由 `book-04-final` 实现语义/effect/edge 契约；[machine declaration v0](runtime-declarations-v0.md) 已由 `book-05-final` 建立；[core helper ABI v0](helper-abi-v0.md) 与 [panic/defer v0](panic-defer-v0.md) 已由 `book-06-final` 稳定；Book 10新增[Go panic provider ABI v1](go-panic-provider-v1.md)、[current-context/language-frame provider ABI v1](language-frame-provider-v1.md)、[Go map provider ABI v1](go-map-provider-v1.md)、[Go slice provider ABI v1](go-slice-provider-v1.md)和[Go channel provider ABI v1](go-channel-provider-v1.md)纵切；Book 8 已实现 [Linux x86-64 scheduler context](scheduler-context-candidate-v0.md) 与 scheduler-integrated stack/root/wait 协议，并通过 300 秒 stage stability；长期 profile 由 Book 23 执行
> 目标：每个 MIR/runtime/compatibility operation 都有唯一、版本化、可测试的语义和 ABI owner

每个 operation 记录：MIR 语义、参数/结果、managed pointer/ownership、allocation/blocking/safepoint、panic/unwind、memory effect、producer/consumer、允许优化、compatibility mapping 和双边测试。

| Operation family | 语义建立 | ABI/实现稳定 |
| --- | --- | --- |
| allocation、typed copy、zero、barrier | 第 4 卷 MIR | object helper 已由第 6 卷稳定；第 7 卷已实现 precise GC barrier candidate；Book 10 [slice provider v1](go-slice-provider-v1.md) 已接pointer-bearing production copy |
| map、interface、closure、defer/panic | 第 4 卷 MIR | [第 6 卷 helper ABI v0](helper-abi-v0.md) |
| root、safepoint、stack growth | 第 4—5 卷 lowering | 第 8 卷 scheduler/channel 集成已通过三 profile，300 秒 stage stability 后锁定 |
| goroutine、channel、select、park/ready | 第 4 卷 MIR | 第 8 卷 ABI v0 已实现；Book 10 [channel provider v1](go-channel-provider-v1.md) 已接 channel production source并闭合nil wait、buffered root与非搬迁active-mark delivery；typed Runtime select staging/winner/cancel、versioned consumer ABI及scalar source→HIR→MIR→LLVM producer已闭合，O2派生栈指针搬迁、interface payload与capsule仍实施中 |
| syscall、netpoll、timer | 第 5 卷 declaration | 第 8 卷 Linux x86-64 实现，300 秒 stage stability 后锁定 |
| arbitrary-PC async preemption | 第 7—8 卷 metadata/scheduler protocol | 第 18 卷按 ADR-0028/0039 稳定 `auto/on/off`、signal trampoline 与 cooperative fallback |
| stdlib reflect/unsafe dynamic operation | 第 6 卷 metadata | 第 10 卷核心 descriptor，第 20/21 卷 public surface |
| pin/handle、foreign enter/exit、callback/thread attach | 第 7—8 卷 candidate | 第 16 卷稳定，第 17 卷对比 |
| asm stackmap/unwind/preemption region | 第 7—8 卷 protocol | 第 18 卷稳定，第 19 卷对比 |
| noescape/nosplit/linkname/barrier directive | 第 4—8 卷既有 contract | 第 18 卷 compatibility mapping |

兼容形式必须映射到已存在的 native operation，不能让 codegen 临时发明 helper signature，或让 runtime按“来自 Go 源码”增加动态分支。zero-tax evidence 由 `docs/performance/` 管理。
