<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# MIR → LLVM Lowering Contract v0

> 状态：`book-05-final` 已稳定  
> Producer → consumer：verified `mir::core::Body` → LLVM 23 optimizer/TargetMachine  
> 实现锚点：`codegen::production::ProductionBackend`、`LoweringAudit`

## 1. 入口不变量

后端只接收通过 `mir::core::Verifier` 的 concrete MIR。generic type parameter、invalid type、缺失 terminator、错误
effect/edge、悬空 local/block ID 在创建 LLVMContext/TargetMachine 前拒绝。每个 artifact 保存 source MIR semantic
hash，便于把 IR/object evidence 反查到确定输入。

target triple 必须显式提供并由 LLVM `TargetRegistry::lookupTarget` 接受；module triple 与 DataLayout 都来自同一个
`TargetMachine`。不能用 host layout 为 cross target 生成 GEP、aggregate 或 ABI classification。

## 2. Integer 与 poison 边界

Go-compatible signed integer `+`、`-`、`*` 按固定宽度 wrap。默认 LLVM lowering 是普通 `add/sub/mul`，不加
`nsw`/`nuw`。只有独立 proof helper 和正反例共同证明时才允许增加 flag。

signed division/remainder 显式处理：

- divisor 为 0：进入 trap/panic adapter，不执行 LLVM `sdiv/srem`；
- `minInt / -1`：结果是 `minInt`；
- `minInt % -1`：结果是 0；
- 其余路径才执行 `sdiv/srem`。

这避免 LLVM 对 overflow pair 的 poison/undefined behavior。shift、narrowing conversion 和 unsigned arithmetic 在实现
专用 MIR type/operator 前 fail closed，不能借 signed i64 猜测。

## 3. Memory、pointer 与 aggregate

Book 5 scalar backend 为每个 concrete non-void local 建立 entry-block alloca，Parameter 先 store，再从 MIR place 执行
load/store。该形式是 correctness baseline，mem2reg 等 PassBuilder 优化不得改变 observable result。

v0 不为普通 GEP 添加 `inbounds`，不凭 source field/index 猜测 pointer provenance。projected place、aggregate storage、
dynamic length 和未知 address space 在 layout/object contract 未闭合时返回 `UnsupportedMIR`。`AddressOf` 只接受无
projection 的 local。

Layout engine 的 scalar/array/struct/tuple/slice/string/closure shell 结果必须与同一 target 的 LLVM `DataLayout`/
`StructLayout` 交叉校验，同时保留显式 padding offset 和 pointer bitmap。pointer bitmap 是 Book 7 输入候选，不是已
冻结 stack-map binary encoding。

## 4. Floating point、GEP 与 atomic audit

当前 concrete MIR 没有 float/atomic operator，因此 v0 的正确行为是拒绝，而不是映射到任意 LLVM instruction。
`LoweringAudit` 在发布前记录：

```text
nsw_flags
nuw_flags
inbounds_geps
fast_math_flags
unproven_call_attributes
verifier_failures
runtime_declarations
safepoint_markers
```

Book 5 corpus 对前五项要求为 0。以后实现 float 必须保留 NaN、negative zero、conversion 和 FMA 边界；实现 atomic
必须逐项映射 `docs/spec/memory-model.md` 的 order，而不是默认 `seq_cst` 或 host behavior。

## 5. CFG 与结果

- 每个 MIR basic block 先建立 LLVM block，再降低内容，forward edge 不依赖创建顺序；
- `Goto` 对应 `br`，`SwitchInt` 对应有显式 default 的 `switch`；
- `Return` 0/1/N 个值分别对应 void、scalar、literal LLVM struct；
- `Unreachable` 显式生成 `unreachable`；
- MIR `Panic` 调用 versioned `begin_panic` declaration 后 unreachable；
- direct call 在 package function table 建立前 fail closed；indirect/runtime call 只能经 versioned registry。

safe division 会在一个 MIR block 内产生额外 LLVM control blocks。这是合法的 lowering refinement；semantic
differential 比较 observable result，不要求两层 CFG block 数相同。

## 6. Runtime operation declaration

MIR runtime operation v1 的 semantic/effect/edge 是 source contract；machine helper 使用独立 declaration v0 symbol。
后端从 `RuntimeRegistry` 取得 symbol、status-edge、effect 与 convergent 属性，不允许 lowering 分支临时拼 helper 名。

`MaySafepoint`/`MayBlock`/`Synchronize` declaration 标为 `convergent`，防止 optimizer 任意复制/合并其控制意义；无
panic operation 才标 `nounwind`。这些 attribute 只表达已证明事实，不能把普通 memory read/write 擦除。runtime
result adapter 和真正 panic payload 由 Book 6 实现。

## 7. Optimization 与 verifier

module 在返回 artifact 前运行 LLVM verifier；`optimize()` 在 PassBuilder pipeline 前后再次验证。O0 使用
`buildO0DefaultPipeline`，O1/O2/O3 使用对应 `buildPerModuleDefaultPipeline`。同一 artifact 至多优化一次，object 与
assembly 都从 verifier-clean module 原子发布。

O0/O2 differential 的 oracle 是程序 exit/stdout/stderr 与已分类 panic，不是 IR 文本相等。任何差异先最小化并归类；
不得通过删除 O2 case 让 gate 变绿。

## 8. Object、debug 与 lifecycle

`ProductionArtifact` 用 PImpl 共同持有 LLVMContext、Module 和 TargetMachine，LLVM object 不越过 context lifetime。
object/assembly 先写同目录 unique temporary，再 rename 发布；失败时不能留下看似成功的最终路径。

每个 module 带 `.lions.module` registration shell。generated function 带 target unwind-table request。DIBuilder 生成
compile unit、file、subprogram 和 concrete local/parameter declaration；O0/O2 的 `isOptimized` 必须与 pipeline
一致。第 6—8 卷仍需扩展真实 source path/line、panic traceback 与 stack-map consumer。

改变整数 observable semantics、pointer provenance、runtime call effect、atomic mapping 或 optimization promise 需要
新 lowering contract version。增加 verifier-clean target 支持、且 audit/semantic conformance 不变，可作为 v0 的
兼容扩展。
