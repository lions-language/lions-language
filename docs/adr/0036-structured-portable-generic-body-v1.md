<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0036：Structured Portable Generic Body v1

> 状态：Accepted / implemented  
> 日期：2026-08-28  
> 决策范围：跨 package generic checked body、private closure 与 importer monomorphization  
> 前置决策：ADR-0021、ADR-0029、G10-008

## Context

export metadata v0 只实现了一个精确 body：`return argument`。Go 1.24.6 `internal/abi.Escape[T]` 的可观察
返回值虽然仍是参数，但它在不可静态判假的 package bool 分支中把 `T` 装箱写入 package `any` 全局；这个
store 是逃逸语义，不允许 importer 把函数简化成 identity。按函数名、源文本或“返回值相同”特判都会丢失
checked semantics。

ADR-0029 已决定 importer full monomorphization 和 body-private dependency closure。与 rustc metadata/mono item
分层相同，persistent body 必须使用 binder/global definition identity，而不能序列化 session-local AST/HIR ID 或
让 importer 重新 type-check 源码。

## Decision

1. 保留 export envelope schema v0：它的 `portable_body` 原本就是带自身版本的 opaque canonical payload，ABI
   digest 已覆盖完整 body。新 dialect 使用 `portable-hir-v1:` 前缀；v0 importer 对它 fail closed 为
   `UnsupportedBody`，不重释 v0 identity body。
2. v1 payload 是有界、canonical 的结构化 CFG，不保存源码。首批 value 只有 value argument 与 persistent
   private-global definition key；instruction 只有 interface-box global store；terminator 支持 goto、package-bool
   conditional branch 与 return argument。
3. codec 验证 schema、lowercase canonical encoding、argument/global reference、block target、instruction limit、
   全 block reachable 与 exact re-encode。global key 必须是 `def-sha256` persistent identity。
4. producer 只从 finalized syntax shape 和 semantic object/type facts 投影：branch condition 必须是 package bool，
   store destination 必须是 private package interface global，source/return 必须是同一 checked parameter。函数名和
   原始源码 spelling 不参与判断。
5. body 中引用的 private global 与 `private_definition_keys` 必须集合 exact；对应 object 必须随 metadata 导出且
   `exported=false`。缺失、额外或 public closure 均拒绝。
6. G10-008 只有在 v1 importer 用 concrete type重建 branch/interface store/return，并将逃逸 effect summary反馈
   caller/escape analysis 后才关闭。仅 producer/reader 落地记为 `implementing/producer`。

## Consequences

- 同形状、alpha-renamed 的 checked generic 得到相同 body semantics，同时 source provenance 仍独立记账；
- private package globals只因某 generic body实际引用才进入 closure，不会把整个 private scope 暴露给 importer；
- 后续 opcode 扩展需要发布新 body dialect 或在 v1 schema内做显式可拒绝扩展，不能让未知 opcode退化为 NOP；
- G10-002/G10-003 的 interface/aggregate MIR 和 Runtime descriptor仍是 v1 importer 可执行的前置条件。

## Acceptance condition

- codec round-trip exact，并拒绝 unsupported version、noncanonical bytes、越界 argument/global、dangling target、
  unreachable block 和 resource overflow；
- checked producer 对 identity v0 与 branch/interface-store v1 同包投影稳定，private closure 缺失/public mutation
  全拒绝；
- 历史v0 importer明确拒绝v1且不发布object；v1 importer由两个独立consumer生成同一InstanceKey/COMDAT，
  并以 escape-sensitive caller test证明 store effect没有被 identity-fold 掉。

## 2026-08-29 实施结果

- importer以concrete bool/int type argument重建三段CFG；private global使用原package path/name的外部symbol
  identity，不在consumer中复制global；
- `InterfaceBox` MIR verifier要求一个scalar input、一个empty-interface global output和normal/panic edge，
  CodeGen构造冻结的operation frame并调用Runtime v0 helper；
- 两个consumer object逐字节一致，均保留两个private-global relocation与interface-box runtime relocation；
- importer output记录参数0 may-escape summary；private-global type mismatch在object publication前拒绝；
- 真实`internal/abi` probe越过`Escape[T]`，新首错为`TypeFor[T]` body，转入G10-009。
