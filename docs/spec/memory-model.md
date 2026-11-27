# Lions Memory Model

> 状态：Book 08 scheduler-integrated v0；单 goroutine sequencing 与并发 happens-before 已实现并通过 gate  
> 完整责任：第 4 卷建立顺序执行/effect 基础，第 8 卷完成并发模型，第 11—12 卷复验 foreign/asm 边界，第 14 卷冻结 v1

## 必须回答的问题

1. 哪些 read、write、atomic、channel、lock、goroutine start/exit 和 runtime event 构成 memory operation？
2. sequenced-before、synchronized-before 与 happens-before 如何定义？
3. race-free 程序获得什么可观察保证，含 data race 的程序有哪些受限结果？
4. Lions atomic operation 如何映射到 LLVM atomic ordering，compiler 可以进行哪些 reorder？
5. GC barrier、safepoint、stack copy 和 scheduler state transition 是否构成用户可见同步？

## 分卷交付

- 第 4 卷：固定单 goroutine evaluation order、MIR effect、volatile/atomic/runtime operation 边界。
- 第 5 卷：为每种 Lions atomic/reordering 规则建立 LLVM lowering table，禁止凭优化便利增强或削弱语义。
- 第 8 卷：定义 goroutine、channel close/send/receive、mutex、atomic、timer/cancel 的同步关系和 data-race 边界。
- 第 11—12 卷：复验 foreign call/callback、assembly/atomic 与 directive 不会削弱 happens-before。
- 第 14 卷：用 litmus test、race-free differential 与 optimizer stress 完成 public v1 复验。

Book 08 的并发条款见下文；FFI/assembly 边界与 public v1 仍由第 11—14 卷复验。

## Book 4 单 goroutine sequencing contract

本节以固定 Go 1.24.6 `doc/go_spec.html#Order_of_evaluation` 与 assignment/select 条款为 normative source。
Book 4 的 temporary-first assignment、ordered select operands、显式 edge/effect、MIR differential 与 per-pass verifier
已经为本节的 target-independent compiler contract 提供实现证据；这不代表第 8 卷并发 happens-before 已完成。

在单个goroutine内：

1. statement按control-flow实际选择的路径执行；同一basic block内MIR statement按序sequenced-before；
2. expression/assignment/return中的function call、method call、receive与binary logical operation按lexical
   left-to-right顺序；short-circuit右operand只在所选edge执行；
3. assignment先求值LHS index/deref operand与全部RHS，再从左到右写回；写回途中panic不回滚已完成store；
4. select进入时按case source order各求值一次channel与send RHS，receive LHS仅在case被选中后求值；
5. `defer`/`go`的callee与arguments在statement执行时求值；registration/launch是后续独立runtime effect；
6. Go规范未规定普通operand之间全序的地方仍保持未规定。compiler可选deterministic实现顺序，但不得把一次Go
   compiler观察提升为public promise。

## Book 4 MIR effect 与重排 contract

MIR operation至少分类为`Read/Write(place-set)`、`Allocate`、`MayPanic`、`MayBlock`、`MaySafepoint`、`Launch`、
`Synchronize`、`Foreign`、`Volatile`与`Atomic(order)`。unknown call保守读写unknown memory并可能panic/safepoint。

compiler只有在证明以下条件时才能交换/删除operation：

- 不改变规范要求的observable event顺序与allowed result set；
- 无alias冲突，且不会改变read/write结果；
- 不改变可能发生的第一个panic、blocking、launch或foreign effect；
- 不跨越safepoint缩短managed reference的必要liveness；
- 不削弱volatile/atomic/runtime operation的order contract。

## Book 8 并发执行与 happens-before

一次普通 read/write 是对一个 memory location 的非 atomic 访问。G start、channel send/receive/close、mutex unlock/lock、semaphore release/acquire、
note notify/wait、atomic operation 是 synchronization event。单 G 的 sequenced-before 与下列 synchronized-before 的传递闭包构成 happens-before：

1. 创建 G 前对 go statement 的函数值/参数求值与 runtime publication synchronized-before 新 G 的 entry；G exit 本身不自动同步，必须由 channel、lock
   或其他同步事件观察。
2. 对同一 channel，完成的 send synchronized-before 接收该 value 的 receive；unbuffered rendezvous 双方在 copy 完成点同步。capacity=C 的 buffered
   channel 中第 k 次 receive synchronized-before 第 k+C 次 send 完成。close synchronized-before 任何因 closed 观察到 zero/false 的 receive。
3. Mutex 的第 n 次 unlock synchronized-before 后续成功获得 locked state 的 lock；Mutex 不绑定 G owner，unlock 可以由不同 G 执行。Semaphore permit 的 release synchronized-before 实际消费该
   permit 的 acquire。Note notify synchronized-before 被该 generation 唤醒或观察 sticky bit 的 wait。
4. Timer fire/cancel 与 netpoll readiness 只同步 runtime wait bookkeeping；它们不替用户程序发布任意普通 memory，除非该 memory 已通过同一
   condition lock、channel 或 atomic event 排序。

两个普通访问并发、访问同一 location、至少一个为 write 且不由 happens-before 排序时构成 data race。Race-free 程序观察到与某个满足上述
partial order 的 sequentially consistent interleaving 一致的结果。含 data race 的程序不得导致 runtime 内存安全破坏，但普通 read 的具体 value
不作跨架构可移植保证；compiler 不能凭 race 存在凭空制造越界 pointer 或破坏 runtime metadata。

## Atomic 与 compiler/runtime 内部事件

Lions v0 atomic 对应 C++/LLVM 的 relaxed、acquire、release、acq_rel、seq_cst：acquire load 读到 release sequence 的值时建立 synchronized-before；
seq_cst 另进入单一 total order。Compiler lowering 必须保持 ordering 至少同等强度，不得把普通 access 提升为 atomic，也不得用 GC barrier 替代
用户 atomic。具体 LLVM mapping 沿用第 5 卷 lowering contract。

Scheduler queue lock、park publication、GC write barrier、safepoint、stack copy 与 cooperative preemption 是实现内部 ordering，本身不产生额外
用户可见 synchronization。它们必须保持已由语言事件建立的 happens-before：stack relocation 不改变 location identity，GC 不得让已发布 pointer
失效，ready 必须在 condition state 发布后发生。Syscall/foreign operation 只按其公开 API 和显式 atomic/lock 形成用户同步。
