<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Go Channel Provider ABI v1 与 managed make v2

> 状态：Book 10 production vertical slice；Operation ABI v0 保持冻结
> 实现：`include/lions/Runtime/ChannelABI.h`、`lib/Runtime/ChannelABI.cpp`

## 目标与边界

Channel ABI v1 把 checked Go `make(chan T, n)`、`len/cap`、send、receive/comma-ok 与
`close` 从 HIR/MIR 接到 Book 8 `Channel`/wait-node/scheduler 实现；同family现另冻结select Runtime consumer及scalar
source→Executable HIR→typed MIR→LLVM producer。它是独立 provider family，不能把
v1 frame 解释成旧 `lions.rt.v0.channel_*` Operation ABI frame。

当前 v1 已闭合标量元素的 production compile、buffered/unbuffered handoff、close wakeup、nil send/receive永久阻塞、
可恢复的nil/double-close/send-on-closed panic，以及pointer-bearing/aggregate buffered payload的descriptor、owned root、
typed copy/zero和drain/delete释放。非select send/receive又以managed staging完成active concurrent-mark交付，wait owner
可更新payload/ok语言帧地址。底层`Channel::select`现也为每个typed case持有managed staging，并通过共享wait identity完成
winner/close/cancel清理；`lions.rt.v1.channel_select`已冻结其consumer frame、nil/default/original-index adapter，scalar
Go select也已产生同一v1 frame并完成真实link-run。O2 production派生栈指针的physical+semantic stack-map搬迁以及
pointer/aggregate/interface payload已闭合。以下内容仍阻塞 `B10-C019/C020`：B10-C012 production stack/global managed-root
publication、channel production handle lifetime、并发stress与scheduler capsule。

## 符号与 frame

| 符号 | frame | 大小（Linux/amd64） | 语义 |
| --- | --- | ---: | --- |
| `lions.rt.v1.channel_make` | `MakeFrameV1` | 48 | element descriptor、capacity、`Channel **result` |
| `lions.rt.v2.channel_make` | `MakeFrameV2` | 48 | 同字段顺序；返回Runtime Heap owner，caller不得`delete` |
| `lions.rt.v1.channel_length` | `MeasureFrameV1` | 24 | nil 为 0，其他返回 buffered count |
| `lions.rt.v1.channel_capacity` | `MeasureFrameV1` | 24 | nil 为 0，其他返回冻结 capacity |
| `lions.rt.v1.channel_send` | `SendFrameV1` | 32 | typed byte payload；blocking flag |
| `lions.rt.v1.channel_receive` | `ReceiveFrameV1` | 40 | typed result、comma-ok 与 blocking flag |
| `lions.rt.v1.channel_close` | `CloseFrameV1` | 16 | 首次 close 成功，重复 close 返回 `Closed` |
| `lions.rt.v1.channel_select` | `SelectFrameV1` | 48 | 40-byte case array、case count、chosen、default；最多65536个communication case |

v1 operation frame的`abi_version`必须为1，`MakeFrameV2`必须为2；`frame_size`必须精确匹配，reserved byte必须为0；
缺失descriptor、result storage或payload address时fail closed。两个make版本互相拒绝，禁止把v1 native owner与v2 managed
owner混用。`MakeFrameV1.scheduler`/`MakeFrameV2.scheduler`非空时显式选定 owner；为空时优先绑定
当前正在执行的 Scheduler goroutine，否则使用 bootstrap scheduler。这样 compiler 产物不固化 Scheduler 地址，
阻塞操作仍可经同一 wait-node owner park/resume。

make frame的`runtime`非空时显式选择payload所属Runtime；为空时使用default Runtime。provider必须把完整element
descriptor交给Channel，不能只保留size。typed channel的buffer与非select parked staging使用Runtime managed
allocation，每个稳定payload owner发布一个owned root slot；写入、读出与closed receive zero分别走typed-copy和typed
zero。可能park的receive把最终payload/ok地址登记到Scheduler wait owner；地址属于copying stack时随stack搬迁更新，
consume/cancel后注销。drain及Channel析构注销root，使payload与其传递目标可在下一次collection回收。按size构造的Book 8 raw Channel
继续服务既有低层测试。typed Runtime select为每个case分配同类managed owner，所有case共享一个Scheduler wait node；CAS
winner只交付被选case，恢复或cancel会从全部channel queue移除loser并随`SelectState`析构注销root。compiler producer把
source-order case归一化为typed MIR Case/Default/Panic edge，在栈上物化冻结frame；未覆盖的interface/stack-relocation不能由
该scalar producer或Book 8 pointer-free测试外推为完整production closure。

v1 make保持既有`new Channel`所有权，兼容已冻结的显式`delete` consumer。v2不能重释v1：它先在Runtime Heap中分配
`sizeof(Channel)`的pointer-free owner，再placement-construct同一`Channel *`并登记reachability finalizer。active concurrent
mark期间只有本cycle新分配的black object允许登记finalizer，white/grey object和sweeping阶段继续fail closed。最后一个已发布
root清除后，第一次collection只把finalizer排队并保持对象；`runFinalizers`执行Channel析构、注销buffer/staging owned roots，
下一次collection才回收handle和已失去根的payload target，重复drain不会重复析构。

v2当前只在ABI bilateral fixture中由真实module root消费，production compiler仍发出v1。compiler切换v2之前必须由B10-C012
把channel语义身份保留到MIR managed pointer，并让local/global/aggregate/interface root经physical+semantic stack map与module
descriptor进入同一Runtime Heap；harness手工root、永久native registry或禁用collection都不能作为production lifetime证据。

`SelectCaseV1`按源码ordinal保存channel、send/receive storage、可选comma-ok storage、operation和7个reserved byte；
`SelectFrameV1`保存可选current Scheduler约束、case array/count、chosen输出、has-default和7个reserved byte。nil channel case
按Go `selectgo`语义从poll/lock order过滤，但winner必须映射回原ordinal；无ready case且有default返回`WouldBlock`并保持
`chosen=uintptr_max`，无default的全nil select提交一个无channel owner的Select wait。未知operation、超过65536个case、
缺失方向对应storage或非零reserved均fail closed。

该frame-root合同只证明Runtime/Scheduler能更新显式登记的地址。O2 production body还可能把其他派生栈地址溢出到物理
栈槽；这些位置必须由B10-C015的physical+semantic stack map精确描述后才能在搬迁时改写。当前禁止以conservative整栈
扫描、关闭优化、禁用concurrent mark或保留旧栈副本规避这一缺口。

## Status 与 panic 边

`StatusV1` 固定为 `Ok=0`、`WouldBlock=1`、`Closed=2`、`InvalidArgument=3`、
`StateViolation=4`、`AllocationFailure=5`。production lowering把返回值先写入 MIR status local：0 进入 normal edge，
非 0 进入显式 panic edge；后者继续走 current execution context、language-frame unwind 和 direct recover，不能直接
以 `ud2`、C++ exception 或 adapter 进程退出替代。

closed receive 先耗尽 buffer，随后逐次返回 element zero 与 `ok=false`；close 会唤醒 blocked receiver 为
`zero,false`，并唤醒 blocked sender 为 `Closed`，由 caller frame 的 panic/recover 协议处理。

blocking send/receive的channel为nil时，provider在`Scheduler::current()`上prepare并commit对应wait node，但不保存任何
channel owner或wake路径；因此G保持Waiting，只有runtime shutdown/deadlock处置可以结束它。nonblocking内部探测返回
`WouldBlock`。没有current Scheduler的bootstrap线程不能伪造goroutine，继续返回InvalidArgument；`close(nil)`也保持
InvalidArgument并进入同一panic/recover协议。

## 证据

- `stdlib.channel-provider-abi-v1` 冻结五类v1 channel frame、48-byte make v2及select 40/48-byte case/frame、26 个 mutation、buffered/closed、sender/receiver wakeup与nil park；
  pointer-bearing ABI case强制STW锁定传递root，又在active mark中覆盖双向handoff、close zero与128 KiB parked stack
  frame-root relocation；同一测试还以两个typed case覆盖receive/send第二case胜出、close zero和external cancel，验证
  exactly-once winner、全部loser queue/root清理，并验证drain与非空Channel析构都会释放root；v2另在active mark中make，
  以module root验证managed handle/buffered pointer target保活及最后引用清除后的exactly-once finalizer与全回收；
- `stdlib.channel-production-probe` 从 19 个 Go body 生成 ELF，锁定 make/length/capacity/send/receive/close relocation
  为 4/1/1/5/5/5；generated `chan *Node`与`chan Payload`分别跨强制STW保活并在drain后回到live baseline，另有三条
  active-mark pointer handoff，并在Release/O2与Sanitize以G10-032b覆盖128 KiB production stack relocation；
- `stdlib.channel-select-mir-provider-v1` 以3个typed MIR body锁定12项verifier mutation、3条v1/0条v0 relocation、
  winner/default/close/cancel与空select park；`stdlib.channel-select-production-probe`再从5个真实Go body生成O2 ELF，锁定
  5条v1/0条v0 relocation和显式go-panic边，link-run覆盖receive/send第二case、`:=`/`=` comma-ok、default、break及
  1 park/1 wake，两个证据均无`ud2`并通过Debug/Release/Sanitize；
- Runtime+Scheduler link-run 覆盖 buffered value 73、unbuffered handoff 83、closed receive `0,false`、
  nil/double close、send-on-closed recover，以及正常路径3次park/3次wake；独立nil sender/receiver保持2次park、0次wake、
  2个waiting且deadlock detector可见，调用后的源码路径未执行；object无`ud2`。
