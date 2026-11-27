<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0035：Descriptor 与 Dynamic-call ABI v1

> 状态：Accepted / implementing  
> 日期：2026-08-28  
> 决策范围：Book 10 compiler/runtime/reflect descriptor 与动态调用边界  
> 前置决策：ADR-0022、ADR-0029、ADR-0030、D10-001

## Context

Object ABI v0 固定了 Book 06—08 的 allocation/map/interface/reflection helper，但它的
`TypeDescriptor` 没有 element/key/function signature，`MethodFunction` 只接收 erased argument/result
pointer；production compiler 也从未发射 descriptor。它无法让 Runtime 或 `reflect` 恢复参数/结果位置、
register/stack pointer bitmap、receiver/variadic 语义或 panic boundary。

Go 1.24.6 将 `internal/abi.Type`/`FuncType`、target-specific `RegArgs` 与
`reflect.newAbiDesc`/`callReflect` 分层：类型携带 GC shape，call descriptor 另外记录每个 value 的位置以及
输入/输出 register 和 stack pointer bitmap。rustc 同样分开 semantic type、`TyAndLayout`、`FnAbi` 与
dynamic shim。Lions 已有 target-derived `LayoutEngine` 和 `CallABI`，不能在 Runtime 中复制或反推布局。

## Decision

1. Object ABI v0 保持冻结并继续跑 Book 06—08 回归；v1 是 superseding contract，不重释或扩字段到 v0。
2. `Lions::Basic` 拥有与 session-local ID、C++ object layout 和绝对地址无关的 canonical descriptor wire
   record。它包含 target/package identity、type identity、kind/layout/GC bitmap、element/key、fields、methods、
   function signature，以及 concrete dynamic-call plan。
3. type/signature 引用使用 256-bit hexadecimal persistent identity，不使用 table traversal ordinal 作为语义
   identity。writer canonical sort；reader 验证 envelope/payload/fingerprint、版本、limits、重复/悬空引用、
   layout/bitmap、call location 和 byte-exact re-encode，任何不一致 fail closed。
4. Frontend 从 finalized `SemanticPackageModel` 投影可达 runtime type graph；CodeGen 的同一 target
   `LayoutEngine`/`CallABI` 决定 size/alignment、parameter/result location 和 stack size。Runtime 只消费已验证
   record，不做 language type checking或 target ABI 分类。
5. production object 把 canonical bytes 放入 `.lions.desc.v1` retained section；archive/link 继续把它作为
   primary object 的一部分传递，避免修改已冻结 Lions archive v0 member schema。绝对地址和 relocation 不进入
   fingerprint。
6. DynamicCallFrame v1 必须携带 descriptor fingerprint、signature identity、argument/result storage bounds 和
   明确 panic boundary。Runtime 先匹配已注册 bundle/plan，再调用 versioned adapter；未知 signature、buffer
   越界、bitmap/location 不一致或 adapter panic/status mismatch 都拒绝。
7. v1 首先只为 production compiler 已能给出 concrete layout 的类型签发 call plan。泛型定义记录 binder
   signature，但只有 importer monomorphization后的 concrete instance 才能生成可执行 plan；不得用零大小或
   erased fallback 伪造 concrete ABI。

## Consequences

- compiler、Runtime 和 reflect 共享一个 fingerprint，同时保持 Runtime 不依赖 compiler component；
- descriptor bytes 可由 object inspector、Runtime registry 和 clean-build reproducibility gate 交叉验证；
- 扩大 HIR/MIR aggregate 支持不会再改变 descriptor ownership，只会使更多已登记 type/call plan 可执行；
- Go assembly trampoline/provider 仍由 Book 12 关闭；Book 10 v1 adapter 不能冒充所有 target 的原生 trampoline。

## Acceptance condition

- canonical writer/reader byte exact，unknown version/kind、digest/fingerprint、duplicate/dangling reference、
  invalid layout/bitmap/location/bounds 与 truncation mutation全拒绝；
- production package compile 的 primary object 确实包含 `.lions.desc.v1`，两次 clean build bytes exact；
- Runtime 注册同一 bundle并成功执行至少 scalar、pointer、aggregate/indirect、receiver 和 panic adapter 双边 case；
- compiler 与 Runtime 对 target/fingerprint mismatch 均 fail closed；v0 Book 06—08 回归全绿。

## Implementation status（2026-08-28）

canonical codec、Frontend producer、`.lions.desc.v1` object retention、Runtime registry/scalar adapter 与六包
clean SDK reproducibility 已落地；7 条 codec mutation、Book 10 精确门禁和 Book 06—08 104 项回归均通过。
这满足 producer/consumer 的最小纵向闭环，但 acceptance 尚未全部关闭：aggregate/indirect adapter 执行、
production startup registration、reflect `Call`/`MakeFunc` 和 Book 12 native trampoline 仍由 G10-005 追踪。
