# Lions Language 语言章程：我们究竟要实现什么

> 状态：`v0.2-source-compatibility-draft`  
> 基线日期：2026-08-20  
> 语言与兼容基线：Go 1.24.6，commit `7f36edc26d4e`  
> 编译器实现：C++20 + LLVM 23  
> 首要 production target：Linux x86-64、ELF  
> 适用范围：Lions compiler、runtime、standard library、module、toolchain、书籍和发布流程

## 一句话使命

Lions 是 Go 1.24.6 的独立源码兼容实现：它接受未经改写的 Go 源码，使用 C++20 compiler、LLVM backend、Lions ABI、Lions runtime 与 Lions 工具链生成 production artifact；它不承诺官方 Go 的二进制 ABI。

读者按严格顺序完成二十三卷并通过全部 Exit Gate 后，得到的必须是同一个可以持续维护、评测和发布的 production language implementation，而不是若干互不兼容的教学 compiler。

## 一、不可偷换的兼容目标

### 1.1 可判定的源码兼容承诺

对固定的 Go 1.24.6、Linux x86-64 target，以及相同且可获得的外部 native dependency，production v1 的目标是：

> 如果官方 `go build` 或 `go test` 能从源码成功处理一个 Go project，`lion build` 或 `lion test` 也必须能够在不修改其 `.go`、Go assembly、cgo preamble 和 module source 的前提下完成对应操作，并产生满足 Go 1.24 specification 与项目测试所要求的可观察行为。

这个量词包含普通第三方 module、固定 Go source distribution 中可构建的 `std`/`cmd`/`internal` package、cgo、Go assembly、Go compiler directive、build constraint、embed、generated source 以及受支持的 build mode。每个项目仍须满足其自身对 C compiler、system library、header、assembler 或 linker 的外部依赖；Lions 不负责凭空提供缺失的系统依赖。

`完整源码支持`不等于：

- 接受官方 Go compiler 生成的 `.a`、`.o`、export data 或 build cache（project 中 target-compatible `.syso` 作为 external native object 单独支持）；
- 使用官方 Go runtime ABI、scheduler、GC 或 linker metadata；
- 保证 Go 未规定的 map iteration、goroutine scheduling、address、diagnostic wording 或 object layout 与某次 Go 执行相同；
- 首个 production release 同时覆盖 Go 1.24.6 以外的版本或 Linux x86-64 以外的所有平台。

### 1.2 四层兼容性必须分别报告

| 层次 | production v1 承诺 | 证据 |
| --- | --- | --- |
| 词法与 grammar | 接受 Go 1.24 的全部 lexical element 与 grammar production | parser corpus、round-trip、fuzz、差分 |
| 语言与库语义 | 保持 Go 1.24 规定的静态与可观察执行语义 | spec mapping、type/execution differential、conformance |
| 项目源码构建 | 从源码处理完整 stdlib、module、cgo、Go asm、directive 与受支持 build mode | locked project corpus、全量 stdlib、compatibility report |
| 二进制/工具行为 | 只支持 manifest 明确承诺的 artifact 与命令行为 | artifact rejection、tool conformance、support matrix |

只写“兼容 Go”而不说明层次的文档，应在 review 中退回。

### 1.3 Lions 是独立实现

Lions 拥有自己的：

- frontend、HIR、MIR、analysis 与 LLVM lowering；
- call ABI、object/type metadata、stack map 与 runtime contract；
- allocator、GC、goroutine scheduler、channel、timer 与 netpoll；
- package archive、module graph、build cache 与 SDK artifact；
- driver、test、benchmark、coverage、formatter、documentation 与 language server。

可以研究 Go、Clang/LLVM 与 rustc 的源码和工程设计，但不得通过链接官方 Go runtime、伪装 Go export data 或依赖未版本化 Go private binary ABI 获得表面兼容。

## 二、production 的定义

production v1 必须同时具备：

- Correctness：每个 compiler stage、ABI 和 runtime protocol 有 verifier、conformance 或 differential evidence。
- Source compatibility：兼容清单中的 Go 1.24.6 source surface 没有未分类缺口。
- Reliability：GC、stack、scheduler、network、panic、cgo、callback 与 assembly 组合 stress/soak 通过。
- Diagnostics：非法输入不会依赖 assertion/crash 报错；ICE 可定位；不支持的 binary artifact fail closed。
- Reproducibility：clean/incremental/parallel build 在锁定输入下可复验。
- Maintainability：ownership、versioned schema、迁移规则、测试 owner 和依赖方向明确。
- Operability：debugger、trace、profile、metrics、panic/fatal report、测试、benchmark、coverage 与升级路径可用。
- Performance：完成与固定 Go 1.24.6 的分阶段公平同机评测，并通过第二十三卷的 performance release gate。
- Security and provenance：许可证、依赖、source/artifact provenance、SBOM 和安全响应可审计。

缺少任一类证据，只能称为 prototype 或 development snapshot，不能发布为 production v1。

## 三、production v1 强制承诺

### 3.1 Compiler pipeline

compiler 主体使用 C++20，并长期保持以下依赖方向：

```text
driver/session
  -> source manager
  -> token + trivia
  -> lossless syntax tree / AST
  -> name resolution + type checking
  -> typed HIR
  -> MIR / CFG
  -> escape + liveness + GC analysis
  -> LLVM IR
  -> optimization + target code generation
  -> object + linker
```

主要阶段必须有 stable identity、source span、dump、verifier、positive/negative/recovery/regression test 和 owner。LLVM 只负责其 IR contract 允许的优化和 codegen；evaluation order、integer overflow、pointer provenance、GC root、safepoint、panic、defer 与 memory model 必须由 Lions 显式保存。

### 3.2 独立 runtime

production runtime 至少包括：

- allocation、type descriptor、object layout、typed copy 与 write barrier；
- 精确 GC、root map、stack walker、safepoint 和可增长 stackful goroutine；
- M:N scheduler、channel、`select`、timer、netpoll、syscall handoff 与 preemption；
- `defer`、`panic/recover`、fatal error、OOM、stack overflow 与 traceback；
- cgo/foreign transition、pin/handle、callback、foreign thread attachment；
- trace、metrics、heap/CPU/block/mutex profile 所需基础设施。

runtime 可使用受约束的 C++、C 和目标相关 assembly，但不能依赖 C++ exception/RTTI 实现语言控制流或动态类型。native frame 中的 managed reference 必须遵守显式 root discipline。

### 3.3 Module 与 Go workspace 兼容

Lions 推荐 `lion.mod`。如果 project 没有 `lion.mod`，工具链必须直接读取 `go.mod`、`go.sum` 和 `go.work`，将其规范化为同一个内部 `ModuleGraph`，且不修改原文件。

如果两种 manifest 同时存在，`lion.mod` 是 Lions 构建的权威输入；与 Go manifest 的冲突必须产生可定位 diagnostic。Lions 可以定义自己的 lock、archive、cache 与 artifact，不得把它们伪装成 Go artifact。

### 3.4 完整 standard library source surface

production v1 必须提供 Go 1.24.6 public standard library API 的完整源码可用性，包括 `reflect`、`runtime`、`unsafe`、`syscall` 和平台适用包；具体 exported API 集合由固定 Go 源码树 `api/` record 与 source inventory 生成。平台不适用或仅供 Go toolchain 内部使用的 package，必须在 manifest 中以规则分类，不能靠人工挑选“常用包”。

Lions SDK 可以重写 portable package，也可以在许可证允许且经过 provenance 审核时移植源码；最终链接的是 Lions archive 与 Lions runtime。

### 3.5 cgo、Go assembly 与 directive 的零额外兼容税

Lions 接受现有 Go 1.24.6 source form，但可以在编译期转换为自己的 native mechanism：

- cgo：识别 `import "C"` 与 preamble，使用 Clang 解析 C declaration/layout，生成 Lions FFI metadata 和 stub；
- Go assembly：解析 Plan 9 syntax、`textflag.h`、`go_asm.h` 与 ABI annotation，转换为 LLVM MC/IR 或 Lions target assembly；
- compiler directive：解析固定版本的 `//go:*`，映射到 symbol、escape、stack、root、barrier、FFI 与 build contract，并由 verifier 检查。

这里的“零成本”严格定义为零额外兼容税（zero additional compatibility tax）：兼容输入与等价 Lions-native 写法必须在 canonical MIR/runtime operation/ABI 层汇合；不得仅因兼容身份引入 interpreter、长期动态 adapter、额外 runtime dispatch 或可消除 wrapper。cgo 必需的 pinning、root、scheduler/foreign transition、callback 和 C ABI 成本属于语义成本，不属于兼容税。

无法证明 IR 等价时，必须用 compatibility-vs-native benchmark 给出 95% confidence interval；具体判定见 [`../performance/performance-charter.md`](../performance/performance-charter.md)。

### 3.6 工具链

production v1 至少提供：

- `lion build/test/run/install` 与 package pattern；
- `lion.mod` 及 `go.mod/go.sum/go.work` 输入、vendor/offline build；
- cgo、Go assembly、embed、generate、coverage、benchmark 与受支持 build mode；
- formatter、documentation、debugger、crash diagnostic、trace/profile/metrics；
- language server 的 completion、hover、definition、reference、rename 与增量诊断；
- clean-room build、artifact packaging、version/migration/known-limitations report。

`lion generate` 读取现有 `//go:generate` 时，可以在 action plan 中把首命令 `go` 重定向为 `lion`，但不得修改源文件；由源码提供的 generator 同样必须先由 Lions 构建。该工具期转换不进入最终程序 runtime。

### 3.7 平台

| 平台 | v1 角色 | 最低证据 |
| --- | --- | --- |
| Linux x86-64、ELF | production tier | build、test、cgo、asm、debug、stress/soak、performance、release artifact 全路径 |
| Linux AArch64 | secondary tier | layout/ABI/object/cross-build；有锁定 runner 时升级为 execution tier |
| Windows、Darwin、Wasm | post-v1 | 不作为首发 blocker，不得宣称 production support |

## 四、production v1 非目标

- 官方 Go compiler object/archive、export data、build cache、plugin binary 或 runtime ABI 兼容；target-compatible `.syso` external native object 不属于这项排除；
- 混合链接官方 Go runtime 与 Lions package；
- Go 1.24.6 之外版本的无条件源码兼容；
- 首发即提供 Windows、Darwin、Wasm production tier；
- 对 Go 未规定行为提供逐次一致保证；
- 宣称在所有 workload、硬件和平台上胜过 Go。

非目标不允许 silent miscompile。可在 source selection、import、artifact loading 或 link 前识别的越界输入必须尽早给出稳定 diagnostic。

## 五、兼容判定与清单

[`../compatibility/go1.24-manifest.yaml`](../compatibility/go1.24-manifest.yaml) 是 production v1 支持范围的 machine-readable source of truth。差分结果必须分类为：

- `compatible`：满足相同规范结果；
- `unspecified`：Go 不要求唯一结果，Lions 仍在允许集合内；
- `implementation-defined`：Lions 明确记录自己的选择；
- `binary-incompatible`：源码可重新编译，但拒绝 Go artifact；
- `bug`：违反已承诺 contract；
- `unclassified`：尚未解释，production gate 的允许数量为 0。

四个边界判例：

| 输入 | production v1 判定 |
| --- | --- |
| 仅含 `.go` 的第三方 module | 不改源码构建；失败是 compatibility bug |
| 含 cgo、Go assembly 或已知 directive | 编译期转换为 Lions native contract；失败是 compatibility bug |
| 依赖某次 map iteration 或 scheduling 顺序 | 不保证逐次相同，但必须满足 spec/memory model |
| 链接官方 Go `.a`/export data/plugin binary | 以 binary incompatibility diagnostic 拒绝 |

## 六、性能承诺

“最终超越 Go”是 production v1 的 release objective，不是每个 microbenchmark 都必须领先。最终判断以 [`../performance/`](../performance/README.md) 的 versioned benchmark manifest、参考机器、原始数据和统计规则为准。

production v1 至少满足：

- default profile 在相同 source/input/hardware/OS 上比较 `go build` 产物与 `lion build` 产物；
- optimized profile 给双方相同训练 workload/budget，比较 Go PGO 与 Lions PGO + ThinLTO；
- real-application primary composite throughput 的 95% confidence interval 下界至少领先 Go 10%；
- matched throughput 下 p99 latency 不劣于 5%，且至少一个 primary service 改善 10%；
- peak RSS 不劣于 10%；任何 Tier-1 workload 不得有统计显著且超过 5% 的回归；
- compatibility path 与等价 native Lions path 产生相同 canonical IR，或性能比值 95% confidence interval 下界不低于 0.99；
- 编译时间、compiler peak RSS、binary size 与 startup 必须报告；超过 15% 的 startup/binary regression 触发 blocker review。

具体数字在首个可重复 baseline 后通过 ADR 冻结；降低阈值必须重新批准本章程。共享、未隔离主机的结果只能用于趋势，不能签发 release gate。

## 七、分层稳定点

- 第 1 卷：工程依赖、diagnostic/test contract、query/provider 接缝与 performance harness。
- 第 4 卷：MIR semantics 与 generic correctness baseline。
- 第 5 卷：call ABI v0 与 LLVM lowering contract v0。
- 第 6 卷：object/type/helper ABI v0。
- 第 7 卷：collector kernel、stack/stack-map candidate。
- 第 8 卷：scheduler-integrated runtime ABI v0 与 memory model。
- 第 9 卷：package/export/module ABI、`ModuleGraph` 与跨 package generic strategy。
- 第 10 卷：完整 public standard library surface。
- 第 11 卷：cgo/Clang FFI ABI 与 foreign runtime transition。
- 第 12 卷：Go assembly/directive contract 与 Lions build-mode/plugin ABI。
- 第 13 卷：Go 1.24.6 source compatibility closure。
- 第 14 卷：public language/ABI/schema/tool behavior v1、performance 与 release freeze。

`book-NN-final` 是可复现实验快照，只冻结已经到达本卷稳定点的契约。

## 八、完成证据

### 8.1 Correctness 与 compatibility

- Go 1.24 grammar、static semantics、deterministic execution 和 project-build differential 的所有结果已分类。
- full stdlib、cgo、Go assembly、directive、module/workspace 和 build-mode corpus 均无未分类 skip。
- AST/HIR/MIR/LLVM、ABI metadata、GC root 与 runtime state 有 verifier/cross-check。
- `-O0`、default 与 optimized build 没有未解释语义差异。

### 8.2 Runtime 与可靠性

- GC、barrier、stack growth、scheduler、channel、timer、netpoll、panic、cgo/callback/asm 组合通过 stress。
- race-free program 满足 memory model；runtime 无已知 data-race blocker。
- 第 7、8、11、13、14 卷按质量 profile 完成锁定 soak；correctness failure budget 为 0。

### 8.3 工程、性能与发布

- Linux x86-64 artifact 可在 clean environment 安装、运行、调试和复验。
- clean/incremental/parallel build 等价；cache corruption 和 version mismatch fail closed。
- compatibility、performance、security、known-limitations report 与 artifact 使用同一 commit/tag。
- 第六节的 Go 对比 performance gate 已由隔离 runner 完成，原始样本可复算。

详细 corpus、时长、runner 和 failure budget 由 [`../quality/release-profile.md`](../quality/release-profile.md) 定义。

## 九、权威来源与冲突处理

| 问题 | 权威来源 |
| --- | --- |
| Lions 为什么存在、v1 必须达到什么 | 本章程 |
| 某 source/tool/package 是否属于 v1 | compatibility manifest |
| 已承诺语言能力的精确语义 | `docs/spec/` |
| ABI 与 compiler/runtime protocol | `docs/abi/`、`docs/runtime-contract/` |
| 二十三卷顺序、稳定点和 Exit Gate owner | roadmap、ADR-0039 与各卷 README |
| performance workload、方法与阈值 | `docs/performance/` |
| corpus、runner、时长和 failure budget | `docs/quality/` |
| 具体技术选择与取舍 | 已批准 ADR |

发现冲突时先修改所属权威来源，再同步派生文档和测试；禁止只修改测试或只降级措辞来制造通过结果。

## 十、本地源码研究基线

| 对象 | 固定版本 | 主要入口 |
| --- | --- | --- |
| Go compiler/toolchain | Go 1.24.6，`7f36edc26d4e` | `go-compiler-research/workspace/go/src/cmd/compile/`、`src/cmd/go/`、`src/cmd/cgo/`、`src/cmd/asm/`、`src/internal/`、`api/` |
| Go runtime/stdlib | 同上 | `go-runtime-research/workspace/go/src/runtime/` 与 `go-compiler-research/workspace/go/src/` |
| LLVM/Clang | LLVM `23.0.0git`，`dad32c83e524` | `llvm/llvm-project/clang/lib/{Driver,Frontend,Parse,Sema,CodeGen}/`、`llvm/lib/{IR,CodeGen,MC,LTO}/` |
| Rust/rustc | Rust `1.98.0`，`3179a47d6771` | `rust-compiler-research/workspace/rust/compiler/rustc_{driver_impl,session,interface,middle,mir_build,query_impl,codegen_llvm}/` |

本地 Go 1.24 源码 inventory 至少包含 `.go`、`_test.go`、`.s`、`import "C"`、directive 与 `.syso` 分类。引用源码结论时写明路径、symbol、版本、调用链和未覆盖分支。

## 十一、二十三卷严格顺序

```text
工程基础 -> 完整语法 -> 类型系统/泛型 -> HIR/MIR/分析
  -> LLVM/ABI/链接 -> 对象模型/核心 runtime -> GC/stack
  -> goroutine/scheduler/OS -> package/module/build compatibility
  -> 完整 Go 标准库 -> cgo/Clang FFI
  -> Go assembly/directive/build mode -> 生态兼容闭环
  -> production/performance/toolchain/release
```

后卷可以反馈前卷，但不得绕过尚未通过的 Exit Gate 开始正式实现。若新证据要求修改已稳定接口，必须提交 ADR、影响矩阵、迁移计划并重跑所有受影响 gate。

## 十二、变更控制与批准清单

以下变更必须有 ADR、compatibility/performance impact、迁移方案和重新审批：

- 改变 Go 版本基线或 production target；
- 缩小“官方 Go 能从源码构建，Lions 也能构建”的量词；
- 将 cgo、Go assembly、已知 directive 或完整 stdlib 移出 v1；
- 引入 Go binary/runtime ABI compatibility；
- 改变二十三卷顺序、稳定点或证据类别；
- 降低 correctness budget、compatibility gate 或 performance threshold。

第 1 卷进入大规模正文前，评审者必须确认：源码兼容量词、二进制边界、module precedence、零兼容税定义、完整 stdlib/cgo/asm/directive owner、二十三卷顺序、performance gate 与本地版本基线均已明确。后续顺序变更必须由 ADR（当前为 ADR-0039）迁移所有 owner/gate，未确认项不得靠后续章节自行解释。
