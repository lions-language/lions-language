# Lions Language：二十四卷实施路线图与发布门槛

> 状态：第1—9卷已闭合；第9卷local cross-package schema v2 final已通过
> 日期：2026-08-30
> 技术基线：C++20、LLVM 23、Go 1.24.6 语法/语义/源码兼容、独立 Lions runtime  
> 核心约束：二十四卷必须按顺序阅读和实现，所有卷共同演进同一个 production 工程

## 一、路线图解决的问题

这条路线的目标不是“写一个看起来像 Go 的 toy compiler”，而是完成一个能从源码构建 Go 1.24.6 project 的 production implementation。路线图必须同时回答：

1. compiler、LLVM backend、runtime、stdlib、module 与 toolchain 的依赖顺序是什么？
2. 如何逐步实现完整 Go language/stdlib/cgo/asm/directive source surface？
3. 每卷留下什么稳定接口，什么仍允许迁移？
4. 如何用 corpus、verifier、差分、stress、real application 和 benchmark 判断完成？
5. 如何避免为了源码兼容引入额外 runtime 税，并在发布前公平证明整体性能超越固定 Go 基线？

范围与术语以 [`language-charter.md`](language-charter.md) 为准，具体 feature 归属以 [`../compatibility/go1.24-manifest.yaml`](../compatibility/go1.24-manifest.yaml) 为准；初始范围证据见 [`source-compatibility-scope-review.md`](source-compatibility-scope-review.md)。原二十三卷重排由 [ADR-0039](../adr/0039-twenty-three-volume-runtime-io-and-native-comparison-roadmap.md) 冻结，Book 12 性能优化卷及后续编号迁移由 [ADR-0041](../adr/0041-twenty-four-volume-core-performance-optimization-roadmap.md) 修订。

## 二、兼容性和产品边界

### 2.1 production v1 必须做到

- 完整接受 Go 1.24 grammar、静态语义和已规定的可观察语言语义。
- 在 Linux x86-64 上，从源码处理固定 Go 1.24.6 下官方 `go build`/`go test` 可处理的 project。
- 推荐 `lion.mod`，同时直接接受 `go.mod`、`go.sum`、`go.work` 和 vendor tree。
- 提供完整 Go 1.24.6 public stdlib source surface。
- 通过编译期转换接受 cgo、Go Plan 9 assembly、compiler directive、`.syso` 与 manifest 中 build mode。
- 使用 Lions compiler、ABI、runtime、package archive、cache 和 release artifact。
- 在隔离参考机器上通过 correctness、reliability、zero-compatibility-tax 和 Go head-to-head performance gate。

### 2.2 production v1 不承诺

- 读取或链接官方 Go object/archive/export data/runtime ABI/build cache/plugin binary。
- 保证 Go 未规定行为与某次 Go 执行完全一致。
- 首发覆盖所有 GOOS/GOARCH。
- 在所有 microbenchmark、硬件和平台上都快于 Go。

“源码兼容但二进制不兼容”是设计边界，不是临时缺口。

### 2.3 兼容转换的性能边界

cgo、Go assembly 与 directive 可以转换为 Lions native contract，但转换必须在 compile time 完成，并在 canonical MIR/runtime operation/ABI 层汇合。禁止 compatibility interpreter、长期 runtime bridge 或 compatibility-only dispatch。不可消除的 C ABI、pinning、GC root、foreign transition 与 callback 成本是程序语义成本；除此之外的差异必须通过 IR equivalence 或 0.99 performance-ratio gate 解释。

## 三、严格顺序与依赖图

```text
第 1 卷  工程与证据基础
   ↓
第 2 卷  完整 Go syntax frontend
   ↓
第 3 卷  type system 与 generics
   ↓
第 4 卷  HIR/MIR 与 analysis
   ↓
第 5 卷  LLVM backend、ABI、object、link
   ↓
第 6 卷  object model 与 core runtime
   ↓
第 7 卷  precise GC、stack map、growing stack
   ↓
第 8 卷  goroutine、scheduler、channel、OS runtime
   ↓
第 9 卷  package编译、本地import DAG、serial build backbone
   ↓
第 10 卷 内置数据结构、GC、调度器与 core capsule readiness
   ↓
第 11 卷 core runtime Go/Lions performance comparison
   ↓
第 12 卷 core runtime performance optimization and gap closure
   ↓
第 13 卷 raw network stdlib
   ↓
第 14 卷 network performance comparison
   ↓
第 15 卷 file/basic I/O stdlib
   ↓
第 16 卷 file I/O performance comparison
   ↓
第 17 卷 cgo、Clang FFI、foreign runtime boundary
   ↓
第 18 卷 cgo compatibility/performance comparison
   ↓
第 19 卷 Go assembly、directive、build mode/plugin
   ↓
第 20 卷 assembly/directive/build-mode comparison
   ↓
第 21 卷 HTTP/TLS/JSON/encoding/service-data stdlib
   ↓
第 22 卷 remaining long-tail stdlib closure
   ↓
第 23 卷 Go ecosystem + module/cache/CLI toolchain engineering closure
   ↓
第 24 卷 production、performance、release certification
```

这里的顺序是严格的。后卷可以用新证据反馈前卷，但必须提交 ADR、影响矩阵、迁移计划并重跑受影响 gate；不能同时开启多套互相冲突的 ABI/runtime 方案。

各卷详细目录见 [二十四卷书籍索引](../books/README.md)。

## 四、跨卷权威产物

| 产物 | 建立 | 完整/冻结 |
| --- | --- | --- |
| `docs/spec/language.md` | 第 1—2 卷 | 第 3 卷语义完整，第 24 卷 public v1 |
| `docs/spec/memory-model.md` | 第 4 卷 | 第 10 卷 production closure，第 24 卷 public v1 |
| `docs/spec/unsafe.md` | 第 6 卷 | 第 16—19 卷完成 native boundary，第 24 卷 public v1 |
| `docs/abi/` | 第 5 卷 call ABI | 第 6—19 卷分层稳定，第 24 卷 public v1 |
| `docs/runtime-contract/` | 第 4 卷 operation skeleton | 第 10/13/15/17/19 卷分层稳定 |
| compatibility manifest | 第 1 卷 inventory | 第 22 卷 stdlib closure、第 23 卷生态 closure、第 24 卷 release report |
| performance charter/manifest | 第 1 卷 harness | 第 11/12/14/16/18/20 卷 checkpoint/closure，第 24 卷 release gate |
| quality corpus/environment | 第 1 卷 | 每卷追加并锁定，禁止静默删除 |

## 五、贯穿二十四卷的工程主线

### 5.1 一个 repository 与一条 pipeline

每卷只扩展同一个 `lion` driver、IR pipeline、runtime 和 SDK。早期 vertical slice 可以迁移，但不得另建“教学版”和“生产版”两套 compiler。

所有项目生成物也留在这一仓库边界内：build tree、toolchain、cache 与 scratch 进入被忽略的 `out/`，quality/performance evidence 进入被忽略的 `artifacts/`。项目脚本不得默认把中间产物写入系统临时目录；需要自动清理时使用 `out/tmp/<subsystem>/`。

### 5.2 四类正确性证据

- 结构证据：AST/HIR/MIR/LLVM verifier、metadata validator、state invariant。
- 规范证据：条款 ID 到 positive/negative/conformance test 的映射。
- 差分证据：与固定 Go 1.24.6 比较，并分类 unspecified/implementation-defined。
- 系统证据：stress、soak、fault injection、clean-room build 和真实应用。

### 5.3 性能从第一卷开始记账

第 1 卷建立 runner schema、Go baseline capture、benchmark protocol 和 raw-data format；第 5—7 卷持续建立 subsystem baseline；ADR-0026
规定第 8 卷继承既有 evidence 并发布 scheduler-runtime delta；第 10 卷关闭 same-source core readiness，第 11 卷正式比较；
第 12 卷关闭核心差距；第 14、16、18、20 卷分别比较网络、文件、cgo 和 assembly；第 24 卷只对同一 release candidate 执行最终公平 gate，
不临时发明 workload 或删掉回归项。

### 5.4 阶段稳定性与发布长测分层

按 ADR-0027/0039，适用的 runtime/application 实现卷 stage gate 固定运行 300 秒，用于及时发现 crash、deadlock、lost wakeup、
shutdown 与 sanitizer failure。小时级 soak 不再阻塞中间卷：它们统一进入 Book 24 deferred reliability ledger，只有 Book 23
通过、compiler/stdlib/cgo/assembly/build-mode feature complete、同源端到端 workload 可执行且 release candidate 冻结后才开始。
短于 300 秒的 smoke、C++ subsystem harness 和被中断的运行均不能累计或重标为 prerelease evidence。

### 5.5 本地源码优先

设计结论必须回到固定源码树的路径、symbol、调用链和实验。Go 提供兼容语义与 runtime 参考，Clang/LLVM 提供 frontend/ABI/codegen 机制，rustc 提供 query/IR/diagnostic/incremental 工程参考。参考实现不等于复制许可，provenance 与 license 从第 1 卷开始验证。

## 六、二十四卷实施计划

### 第 1 卷：生产级语言工程基础

目标：建立能持续二十四卷的 repository、build/test/diagnostic/query/IR 接缝与最小 LLVM vertical slice。

核心内容：

- CMake/toolchain pinning、directory/target dependency、warning/sanitizer policy。
- driver/session/source manager/diagnostic、stable ID 和 dump protocol。
- minimal token → AST → HIR → MIR → LLVM → ELF pipeline。
- test manifest、golden update discipline、CI artifact、ICE report、ADR/provenance。
- Go 1.24.6 source/directive/stdlib inventory。
- correctness runner 与隔离 performance runner schema；采集官方 Go baseline 的脚本协议。

Exit Gate：debug/release/sanitizer vertical slice 全通过；diagnostic/recovery/ICE 与 LLVM verifier 可复验；inventory 有 digest；performance harness 可重复运行但不要求 Lions 此时领先；生成 `book-01-final`。

### 第 2 卷：完整 Go 1.24 语法前端

目标：接受完整 Go 1.24 lexical/grammar surface，同时保留 formatter、IDE 和恢复所需信息。

核心内容：Unicode/literal/semicolon/comment/directive；recursive-descent + precedence parser；declaration/type/statement/expression/generics；composite literal 歧义；lossless tree/AST/error node；parser fuzz、round-trip 与 Go parse differential。

Exit Gate：166 条 production/14 条 lexical section/7 条 compatibility requirement 全部 verified；固定 Go
6035 production + 56 focused parse-only 为 0 差异；lexer/parser 各 8 seeds、累计 60 分钟 structured fuzz；
Debug/Release/Sanitize 的 7 个 Book 2 test 与 18 个 Book 1 regression 全通过；生成 `book-02-final`。

### 第 3 卷：Go 类型系统与泛型

目标：实现完整静态语义与最小 source importer。

核心内容：scope/init dependency、all types、arbitrary precision constant、assignment/conversion/call/builtin、method/embedding/interface、type parameter/type set/inference/instantiation、cycle 与恢复诊断。

Exit Gate：types2/go-types/compile corpus 差异全分类；多 package source checking 成立；语言规范静态语义完整；生成 `book-03-final`。

### 第 4 卷：HIR、MIR 与程序分析

目标：把源码语义降为可验证、可分析并适合 LLVM 的 IR。

核心内容：typed HIR、MIR place/value/CFG/effect；control-flow lowering；closure/interface/`go`/`defer`/panic edge；dominance/dataflow/escape/liveness；generic correctness strategy；verifier/pass invalidation/reference execution。

Exit Gate：所有 core syntax 可生成合法 MIR；每个 pass 前后 verifier 通过；确定性子集与 Go 差分无未分类结果；生成 `book-04-final`。

### 第 5 卷：LLVM 后端、ABI、Object 与链接

目标：生成可优化、可调试和可链接的真实 ELF artifact。

核心内容：DataLayout、Lions call ABI v0、C ABI boundary；overflow/poison/provenance/float/atomic lowering；safepoint/barrier hook；PassBuilder/LTO；TargetMachine/object/relocation/link；DWARF/unwind；为以后 Go asm/source layout 预留兼容 calling-convention 与 metadata 接缝。

Exit Gate：LLVM verifier、object inspection、C++/assembly ABI probes、O0/O2 differential 通过；Linux x86-64 运行与 AArch64 object smoke 通过；生成 `book-05-final`。

### 第 6 卷：对象模型与核心 Runtime

目标：完成 string/slice/map/interface/closure/reflection metadata 与 panic/defer/recover。

核心内容：descriptor/pointer bitmap/module registration；aggregate layout/helper ABI；map/interface/itab/boxing；function/method value；panic/defer/recover；reflection dynamic call；unsafe layout boundary。

Exit Gate：object/runtime ABI 双边 golden、正常/边界/error path、O0/O2 行为一致；建立对象模型性能基线；生成 `book-06-final`。

### 第 7 卷：精确 GC、Stack Map 与可增长栈

目标：建立 precise collector kernel 与可被 scheduler 集成的 stack protocol candidate。

核心内容：allocator/span/heap；global/stack/register/runtime root；LLVM statepoint/stackmap；native Root/HandleScope；write barrier、mark/sweep/pacing/assist；interior/unsafe/pinning；stack growth/copy/scan/safepoint/traceback。

Exit Gate：tiny heap、forced GC、deep recursion、root matrix、三 profile development smoke 与全历史回归无 correctness/sanitizer failure；锁定 GC/stack Go 对比 trend baseline；生成 `book-07-final`。2 小时 GC/stack stress 延后到 Book 24/pre-release，在 scheduler/runtime 集成完成后执行。

### 第 8 卷：goroutine、调度器与 OS Runtime

目标：完成 M:N concurrency kernel 与 scheduler-integrated runtime ABI；完整 production Go concurrency 能力边界由 Book 08
[`CAPABILITY-GAPS.md`](../books/08-concurrency-os-runtime/CAPABILITY-GAPS.md) 持续跟踪。

核心内容：G/M/P、run queue/work stealing、context switch、park/ready；channel/select；mutex/atomic/memory model；timer/netpoll/deadline；syscall handoff/locked thread；cooperative/async preemption；stack-pointer repair；deadlock/trace/metrics。

Exit Gate：scheduler/channel/timer/netpoll 与 GC/stack/preemption/syscall 组合 stress 通过；五个 Release workload 连续运行 300 秒
stage stability 且零失败；锁定 memory model 和 scheduler/runtime ABI；按 ADR-0026 校验 Book 5—7 inherited evidence 并发布六 kernel
`scheduler-runtime-delta-v1`，delta workload 无缺失/未分类结果，gap 已有 owner/处置；生成 `book-08-final`。完整 same-source
五类 checkpoint 的 readiness 由 Book 10 接管、正式对比由 Book 11 签发，原 14400 秒 scheduler/TCP profile 由 Book 24 prerelease 接管。

### 第 9 卷：Package 编译与本地构建骨架

目标：从source importer演进为Book 10自举所需的hermetic local cross-package production build backbone。

Slice 0—10已经建立source selection、multi-file compiler、identity/export/`.lia`/cache/module和single-package CLI component。ADR-0034
post-final review新增Slice 11：在唯一production `lion`中组合local manifest/import DAG、serial dependency compile、export/archive消费、
dependency ABI invalidation和deterministic `LinkUnit`。完整module fetch/network/parallel/CLI工程不再阻塞Book 9，由Book 23统一关闭。

核心内容：source selection/build tags；package scope/init/import DAG；production multi-file package；versioned export metadata/`.lia`；local serial
dependency build与ABI invalidation；main link和non-main check。manifest/MVS/cache/executor/CLI component继续保留为Book 23输入。

Exit Gate：旧35项component与历史回归保持；production local library→library→main/diamond真实构建；consumer只读export/`.lia`；missing/cycle/
corruption fail closed；clean/warm/stable-ABI/ABI-change各10轮且reverse rebuild closure exact；R09-G01—G05关闭并生成report schema v2的
`book-09-final`与Book 10 consumer v2。

### 第 10 卷：内置数据结构与核心运行时闭环

目标：让 slice、map 等内置数据结构、GC 和调度器通过同一 production Go-source pipeline，并交付 Book 11 可直接测量的
same-source capsule。普通标准库 package 数量和性能胜负都不是本卷量词。

核心内容：slice/map/string/interface/builtin、zero value/panic、descriptor/typed-copy、allocation/root/barrier/GC/stack、
goroutine/channel/select/preemption/scheduler observability、独立 `benchabi` 与 checksum protocol。

Exit Gate：core capability ledger 未分类为0；production executable 的边界/panic/GC/concurrency evidence、三 profile 和 Book 1—9
回归通过；Book 11 capsule 两侧 checksum 相同且可复现；生成 `book-10-final`，不签性能结论。

### 第 11 卷：核心运行时性能对比

目标：正式比较 Go/Lions 的 slice/map/string、GC、scheduler 和对应 compiler/artifact cost。

Exit Gate：same-source/input/checksum、randomized paired sample、95% CI、环境和 raw evidence 完整；显著回归有 owner 和关闭卷；
生成 `book-11-final`。

### 第 12 卷：核心运行时性能优化与差距闭包

目标：暂停功能扩展，使用 Book 11 冻结 workload 关闭 scheduler、map、warm build、slice 与 startup 的阶段性性能差距。

Exit Gate：沿用 ADR-0041 review boundary；correctness/ABI/GC/sanitizer 回归为 0；完整 paired sample 与 95% CI 可重放；
GC、clean build、binary size 护栏无未处置显著退化；生成 `book-12-final`。

### 第 13 卷：基础网络标准库

目标：实现 `net`/`net/netip`、TCP/UDP/Unix socket、pure-Go DNS 与 netpoll production 闭环。只允许提前冻结最小 I/O/FD
契约，不声明 filesystem public surface 完成。

Exit Gate：network inventory/provider 未分类为0；normal/failure/concurrent/resource lifecycle 和 300 秒 loopback stage 通过；
生成 `book-13-final`。

### 第 14 卷：网络性能对比

目标：在受控 loopback/local fixture 上比较 connect/accept、TCP/UDP、并发连接、deadline/netpoll，不混入 HTTP/TLS。

Exit Gate：correctness-qualified raw sample、环境、socket/load identity 和 95% CI 可重放；生成 `book-14-final`。

### 第 15 卷：文件与基础 I/O 标准库

目标：实现 `io`、`io/fs`、`bufio`、文件相关 `os`、path/filepath 及支撑它们的基础 text/byte closure。

Exit Gate：EOF/short I/O/partial failure/symlink/permission/concurrent close 与 resource lifecycle 通过；fixture 可复现；
生成 `book-15-final`。

### 第 16 卷：文件 I/O 性能对比

目标：分开 warm/cold/durability profile，比较 sequential/random/buffered/copy/walk/concurrent file workload。

Exit Gate：cache/filesystem/device state 明确，paired sample 与 95% CI 可重放；生成 `book-16-final`。

### 第 17 卷：cgo、Clang FFI 与 Foreign Runtime

目标：不改 `import "C"` 源码，编译期生成 Lions-native C interop，关闭 Clang ABI、pointer/pin/handle、callback、foreign
thread、blocking transition 和 c-archive/c-shared。

Exit Gate：C ABI、GC/callback/foreign-thread/blocking 300 秒 stage、sanitizer 和 provider 回填通过；生成 `book-17-final`。

### 第 18 卷：cgo 兼容性与性能对比

目标：用同一 C fixture 比较 Go cgo/Lions cgo 的 layout、调用、callback、lifetime、并发和跨边界成本。

Exit Gate：ABI/observable behavior 无未分类差异；paired performance evidence 与 zero-tax 审计完整；生成 `book-18-final`。

### 第 19 卷：Go Assembly、Directive 与 Build Mode

目标：接受 Plan 9 assembly、directive、`.syso` 和 build mode，并关闭 ADR-0028 的完整异步抢占。

Exit Gate：source/control inventory、ABI/stackmap/unwind/GC、`auto/on/off`、directive verifier 和 build-mode workflow 通过；
生成 `book-19-final`。

### 第 20 卷：Assembly、Directive 与 Build Mode 对比

目标：独立比较 assembly/native/fallback kernel、ABI/metadata 和 build-mode artifact，不把实现卷的局部 ratio 当成正式结论。

Exit Gate：object/relocation/metadata/observable behavior 无未分类差异；paired raw evidence 完整；生成 `book-20-final`。

### 第 21 卷：服务与数据处理标准库

目标：在 network/file/cgo/assembly provider 完成后实现 HTTP/URL、TLS/crypto、JSON及其他encoding、compression、template、SQL、
`container/list`/`heap` 和完整 testing workflow。

Exit Gate：package/API/provider scope 未分类为0；vectors/security/failure/concurrency 与 HTTP/TLS/JSON/database 300 秒应用通过；
生成 `book-21-final`。

### 第 22 卷：剩余长尾标准库

目标：关闭固定 Go 1.24.6 Linux/amd64 的剩余 `go/*`、debug、image、archive、legacy service、plugin、`container/ring` 等。

Exit Gate：345 package/18,911 API 共同 inventory 全量 reconciliation；applicable public API coverage 100%，未分类 skip 为0；
生成 `book-22-final`。

### 第 23 卷：Go 生态与工具链工程闭环

目标：把 Book 09 保留的 module/cache/CLI component 接入唯一 production workflow，并在完整 stdlib/native surface 上运行真实项目。

Exit Gate：workspace/MVS/proxy/vendor/offline/parallel cache/CLI 关闭；Tier-1 build/test 100%，三个 service 300 秒 stage 通过；
冻结 Book 24 corpus；生成 `book-23-final`。

### 第 24 卷：Production、性能与 v1.0 发布

目标：对同一 feature-complete release candidate 完成 correctness、reliability、performance、operability、security 和 clean-room release。

Exit Gate：所有前卷保持通过；Book 11/12/14/16/18/20 时间序列和 deferred reliability ledger 在冻结 RC 上复验；24 小时 integrated
soak 与 performance charter 全通过；生成 `book-24-final`，之后才能签发 `v1.0.0`。

## 七、production v1 总发布门槛

### 7.1 Language/compiler correctness

- grammar、type、MIR execution、LLVM optimization differential 无未分类结果。
- 所有主要 IR、metadata 和 ABI 有 verifier/cross-check。
- invalid input 产生稳定 diagnostic；合法 source 不 silent fallback 到 Go toolchain。

### 7.2 Source compatibility

- manifest 所有 `v1-required` 条目都有 owner、test 和 pass evidence。
- Go 1.24.6 public stdlib API/source inventory coverage 100%。
- Tier-1 real-project corpus build/test 100%；未分类 skip/difference budget 为 0。
- 官方 Go binary artifact 均明确拒绝，不误读、不混链。

### 7.3 Runtime/reliability

- precise GC、stack growth、可切换 async preemption、channel、timer、netpoll、panic、cgo、callback、asm 组合通过。
- Linux x86-64 release 的 `auto` effective mode 为 `on`；显式 `off` 的完整 correctness/fallback matrix 通过，开关状态进入 evidence。
- Book 07/08/11/13/15/17/19/20/22 的 deferred profile 只在完整 compiler 同源端到端路径和冻结 RC 上执行并关闭。
- 第 24 卷 integrated profile 连续 24 小时；crash、deadlock、lost wakeup、data corruption 与 sanitizer blocker 为 0。

### 7.4 Performance

- 同 source/input/hardware/OS，default 与 optimized 两个 profile 均有原始数据和 95% CI。
- real-app composite throughput CI 下界至少领先 Go 10%。
- matched throughput p99 不劣于 5%，至少一个 primary service 改善 10%。
- peak RSS 不劣于 10%；Tier-1 无统计显著且超过 5% 的回归。
- compatibility-vs-native path 满足 identical IR 或 ratio CI 下界 0.99。
- compiler time/RSS、binary size、startup 全量报告；异常按 performance charter 处置。

### 7.5 Release engineering

- clean/incremental/parallel build 等价并可复现。
- artifact 可在 clean environment 安装、运行、调试和复验。
- source、dependency、license、SBOM/provenance 与 signature 可追踪。
- blocker 清零；非 blocker 进入公开 known issues。

## 八、质量与性能报告纪律

每个 gate report 必须记录 commit/tag、corpus digest、target、toolchain/flags、environment、seed、raw sample、failure classification 与复现命令。性能数据还必须记录 CPU isolation、NUMA、governor/turbo、thermal/frequency evidence 和 A/B randomized order。

共享 host 只能生成趋势结果。release performance gate 只能在 `docs/performance/reference-machines/` 登记的隔离 runner 上签发。correctness、silent miscompile、crash、deadlock、data corruption、unclassified difference 与 missing required test 的预算均为 0。

## 九、主要风险与预防

| 风险 | 预防措施 |
| --- | --- |
| “任意 Go 代码”变成不可验收口号 | 固定 version/target/external dependency，manifest + project corpus + zero unclassified skip |
| 完整 stdlib/cgo/asm 太晚暴露 ABI 缺口 | 第 5—10 卷预留 contract，第 12—21 卷分段 closure，反馈必须走 ADR |
| 兼容层长期留在 runtime | canonical IR convergence、wrapper audit、0.99 zero-tax gate |
| LLVM 优化破坏 Go 语义 | lowering contract、verifier、O0/default/optimized differential、flag audit |
| GC/stack/scheduler 分别正确但组合失败 | versioned metadata、双边测试、逐级 stress/soak |
| benchmark 为赢而挑 workload | 第 1 卷锁定方法，第 10/12/14/16/18 卷先冻 workload，第 11/13/15/17/19 卷比较，第 23 卷锁定 RC corpus，第 24 卷只执行 |
| 平均吞吐掩盖 tail/RSS 回归 | throughput、p99、RSS、startup、size 与 Tier-1 regression 同时 gating |
| module compatibility 污染 Lions artifact | `ModuleGraph` normalization 与独立 archive/cache schema |
| 书写顺序与实现顺序脱节 | 统一 tag/Exit Gate；上一卷未通过不得进入下一卷正式实现 |

## 十、变更控制

以下变更必须 ADR + compatibility/performance impact + migration plan + 重跑矩阵：Go baseline/target、二十三卷顺序、public grammar/semantics、ABI/runtime metadata、module precedence、source-compatibility quantifier、完整 stdlib/cgo/asm/directive v1 owner、performance threshold 或 failure budget。

允许普通 review 修改章节讲解、示例组织、内部 provisional representation 和不改变语义的优化；但不能借“实现困难”缩小章程。

## 十一、当前状态与下一步

| 项目 | 状态 |
| --- | --- |
| 语言章程 | `v0.2-source-compatibility-draft` |
| compatibility manifest | schema v3；Go 1.24.6 corpus-generated inventory、owner 与 digest lock 已通过 |
| 二十三卷目录与规划 | 已按 ADR-0039 将 core/network/file/cgo/assembly 的实现与比较拆开，服务/长尾 stdlib 后置 |
| performance charter/manifest | executable harness、schema、pinned Go control capture 与 replay gate 已建立；Book 5 三个无分配 kernel、Book 6 六个对象/runtime kernel 与 Book 7 三个 memory/stack kernel 已形成 trend-only baseline，权威阈值仍待隔离 baseline ADR 冻结 |
| ADR | ADR-0001—0039已登记；ADR-0039冻结二十三卷顺序，Book 23关闭工具链工程，Book 24发布 |
| 第 1 卷正文 | 第 00—17 章与可复现实验完成 |
| 第 2 卷正文 | 第 00—17 章完成；完整 lossless Go 1.24 syntax、固定 parser 差分与 fuzz gate 已闭环 |
| 第 3 卷正文 | 第 00—18 章完成；108 个静态语义范围 heading 映射到第 00—18 章，19 条记录全部 verified |
| 第 4 卷正文 | 第 00—18 章与实现完成；MIR runtime operation v1、单 goroutine/effect contract 与 Exit Gate 已闭环 |
| 第 5 卷正文 | 第 00—19 章与实现完成；Call ABI、LLVM lowering、runtime declaration v0 与 ELF object/link/debug gate 已闭环 |
| 第 6 卷正文 | 第 00—17 章与实现完成；object/type/helper ABI v0、module/root registration、复合值、interface、closure 与同步 panic/defer gate 已闭环 |
| 第 7 卷正文 | 第 00—18 章与实现完成；GC/stack candidate、20 slice + 19 chapter test 与 quality schema/runner 已建立；`book-07-final` 已生成 |
| 第9卷正文 | v1 component/single-package evidence保留；S11 local cross-package remediation与R09-G01—G05已关闭，schema v2 `book-09-final`允许进入Book 10 |
| 第10卷正文 | 规划已按 ADR-0039 重置为内置数据结构/GC/调度闭环；旧92包标准库计划与实现日志保留为迁移证据，machine gate尚待重算 |
| compiler implementation | 完整 syntax/source semantic pipeline 保持；production typed HIR/place-based MIR 已接入 target-derived LLVM backend、ELF object/link、DWARF/unwind、跨目标 layout 与独立 core runtime |
| 第 1 卷 quality | Debug/Release/Sanitize 每 profile 精确 18 tests；baseline、golden、negative/recovery、ICE、inventory、performance protocol、architecture、SPDX/provenance 由 `utils/quality/run_book01.py` 聚合到 `artifacts/quality/book-01/` |
| 第 2 卷 quality | Debug/Release/Sanitize 每 profile 精确 7 个 Book 2 tests + 18 个 Book 1 regressions；6035 production + 56 focused parser differential 为 0 差异 |
| 第 3 卷 quality | Debug/Release/Sanitize 每 profile 精确 21 个 Book 3 tests + 7 个 Book 2 + 18 个 Book 1 regressions；338 types + 488 selected compile semantic units 为 0 差异 |
| 第 4 卷 quality | Debug/Release/Sanitize 每 profile 精确 22 个 Book 4 tests + 46 个 Book 1—3 regressions；5-case Go/MIR differential、5-pass verifier 与 generic baseline 为 0 差异/失败 |
| 第 5 卷 quality | Debug/Release/Sanitize 每 profile 精确 23 个 Book 5 tests + 68 个 Book 1—4 regressions；x86/AArch64、ABI/IR/DWARF/unwind 为 0 差异/失败，3 个无分配 Lions/Go kernel 的 checksum diff 与 heap/runtime path 为 0 |
| 第 6 卷 quality | Debug/Release/Sanitize 每 profile 精确 22 个 Book 6 tests + 91 个 Book 1—5 regressions；230 项双边 ABI、21 个 exact symbol、5 类 invalid frame 与 6 个对象 kernel checksum 为 0 差异/失败 |
| 第 7 卷 quality | Debug/Release/Sanitize 每 profile精确 45 个 Book 7 tests 与 113 个 Book 1—6 regressions 已通过；2 safepoint/26 roots、8192 allocations/32 cycles、80-frame stack model 与 3 个 memory kernel checksum 为 0 差异/失败；development-smoke report 通过，7200 秒 soak 延后到 Book 24/pre-release |

第 1 卷 vertical slice 与第 2 卷完整 syntax gate 均已通过。第 3 卷第 00 章在既有 non-caching
`QueryContext` 上固定 package key、不可变 semantic artifact、recovery value、cycle chain 和 fixed-Spec
coverage ownership。第 11—17 章 semantic kernel、source checker 编排与第 18 章完整 go/types differential 已
完成，`book-03-final` 为第 4 卷提供稳定 typed semantic input。第 4 卷已实现 place-based MIR、phase verifier、
analysis、transactional pass、reference interpreter 与包内 generic correctness baseline。第 5 卷已经把 verified MIR
接入 target-derived LLVM backend，完成 Call ABI v0、保守 lowering、runtime declaration、object/link/debug/unwind 与
跨目标 gate。第 6 卷在此基础上实现 object/type/helper ABI v0、独立 allocator seam、复合值、interface、closure 与
同步 panic/defer 主路径；三个 profile 的本卷与全历史回归均通过。`book-06-final` 现在把统一 allocation、GC shape 与
module/global-root registration 交给第 7 卷；下一阶段进入精确 GC、stack map 与可增长栈。persistent query cache、
第 7 卷已实现 precise GC、stack-map producer/consumer、copying stack 与 safepoint candidate，并通过三 profile 45 项短 gate；
`book-07-final` 已由 final runner 重新采集同一批 gate 与历史回归 evidence 并通过。真实 7200 秒 soak 延后到 Book 24/pre-release；
scheduler-integrated stack transition 与 channel wait node 已由第 8 卷反向验证，async preemption 明确保持 cooperative-only，
跨包 generic metadata 仍等待后续卷决策。

第 8 卷已建立 G/M/P/wait-node ABI v0、唯一 scheduler registry、Linux x86-64 context/TLS、bounded local/global/runnext/steal、
128 G/4 M/P stress、统一 park/sync、buffered/unbuffered channel/select，以及 waiting G 的 64→128 KiB downward native stack relocation。
timer、generation-tagged epoll、roots-first syscall P handoff、256-client/1-KiB TCP echo、cooperative preemption、deadlock/dump/trace/metrics
也已接入同一状态机；任意 PC root map 尚不足，因此 async support 明确为 cooperative-only。

2026-08-27 Debug/Release/Sanitize 各精确通过 37/37（共 111），Sanitize 无 ASan/UBSan report；Book 7 safepoint/stack integration
已在三个 build tree 各通过 2/2。manifest/schema/runner、00—18 章与 memory model 均已落盘。用户于 2026-08-27 选择性能迁移 B，
ADR-0026 已把 Book 8 固定为 inherited Book 5—7 evidence + 六 kernel `scheduler-runtime-delta-v1`；ADR-0039 又将完整 same-source
五类 checkpoint 的 readiness/正式比较分别移交 Book 10/11，历史差距保留在 `PERFORMANCE-GAP.md`。ADR-0027 随后把阶段稳定性固定为 300 秒，并将 14400 秒 scheduler/TCP
profile 移交 Book 24。v2 final runner 已重新采集 111/111 tests、6/6 Book 07 regressions，并完成 300.025 秒/38965 workload-run
stage evidence；`artifacts/quality/book-08/report.json` 为 `gating_passed=true`。

2026-08-28 post-final Go 1.24.6 对齐审计把 source helper、typed channel/GC、running stack growth、统一 runtime、自动 worker/OS policy、
panic/integrated evidence 等缺口登记为 R08-G01—G15；Book 09 只能消费 R08-C01—C06。R08-G02 的 select ready-case 选择与 R08-G03 的
Mutex cross-G unlock 在进入 Book 09 前由 Book 08 remediation 关闭，其余条目按 ADR-0039 移交 Book 10/12/14/16/18/20/21/23 或 post-v1 target gate。

同日Book 09 post-final production审计确认ModuleGraph/PackageGraph/ActionGraph/`.lia`/LinkUnit虽有component evidence，但没有进入同一个
production `lion build`。ADR-0034因此保留v1历史报告并新增S11；S11现已关闭本地serial跨package build、artifact消费与dependency ABI
invalidation，schema v2以三profile 117/117、历史585/585和300.036秒stage重新签发并允许进入Book 10；
workspace/MVS/fetch-network/vendor/parallel/full CLI统一移交Book 23“生态与工具链工程闭环”。

2026-08-30 ADR-0039 将 Book 10 从92包标准库优先闭包重置为 builtin/slice/map/GC/scheduler/capsule readiness，
并建立 Book 11—23 的 network/file/cgo/assembly 实现—比较对、服务/长尾 stdlib、生态与发布顺序。现有 Book 10
inventory、SDK、Descriptor ABI 和 opportunistic stdlib 纵切不删除，但旧 schema/runner 在迁移完成前不能签发新 `book-10-final`。
