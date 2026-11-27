<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# MIR Runtime Operations v0 设计稿

> 状态：历史 `book-04-design-draft`；已由 [MIR Runtime Operations v1](mir-operations-v1.md) 取代，未冻结机器 ABI  
> Owner：Book 4固定MIR语义/effect/edge，Book 5—8分别固定lowering、object/GC/scheduler实现

## 1. 这份文档固定什么

MIR runtime operation是compiler向runtime提出的target-independent semantic request。每项固定：参数/结果的语言type、
normal/panic/case edge、ownership、blocking/safepoint与memory effect。它不固定C symbol、calling convention、struct
layout或helper地址。

未知operation version必须fail closed；CodeGen不得把operation name字符串临时拼成helper。

## 2. 共同 record

```text
RuntimeOperation {
  family, version,
  typed_arguments,
  typed_results,
  ownership,
  effects,
  normal_successors,
  panic_successor?,
  source_info,
}
```

`effects` 是固有效果下界，至少使用`Read/Write(place-set)`、`Allocate`、`MayPanic`、`MayBlock`、`MaySafepoint`、
`Launch`、`Synchronize`、`Foreign`、`Volatile`、`Atomic(order)`。backend只能加强保守属性，不能把固有效果删成pure。

## 3. v0 operation family

| Family | 参数/结果语义 | Mandatory effect/edge | 实现owner |
| --- | --- | --- | --- |
| `Allocate` | typed allocation request -> managed reference | Allocate, MayPanic, MaySafepoint；normal/panic | Book 6—7 |
| `TypedZero/Copy` | typed place/value copy request | Read/Write；含barrier requirement | Book 6—7 |
| `MapLookup/Insert/Iter` | map/key/value与comma-ok/iterator state | Read/Write, MayPanic；iterator order未规定 | Book 6 |
| `InterfaceBox/Assert/Dispatch` | concrete/interface/dynamic type request | Allocate?, Read, MayPanic；normal/fail或comma-ok | Book 6 |
| `MakeClosure/IndirectCall` | body/capture与function value call | Allocate?, Read/Write, MayPanic, MaySafepoint | Book 6 |
| `RegisterDefer/RunDefers` | prepared call与defer state version | Read/Write, Allocate?, MayPanic, MaySafepoint；normal/panic | Book 6 |
| `BeginPanic/Recover` | payload/active panic/recover region | control + MayPanic；cleanup/recover/propagate | Book 6 |
| `Spawn` | ownership-transferred prepared call | Launch, Synchronize, Allocate?, MaySafepoint；normal/panic | Book 8 |
| `ChannelSend/Receive/Close` | channel/value/comma-ok | Synchronize, MayBlock, MayPanic, MaySafepoint | Book 8 |
| `Select` | prepared ordered cases -> chosen/results | Synchronize, MayBlock, MayPanic, MaySafepoint；case successors | Book 8 |
| `SafepointPoll` | root-set request | MaySafepoint | Book 7—8 |
| `ForeignCall` | typed foreign transition | Foreign, Read/Write(Unknown), MayPanic?, MaySafepoint | Book 11 |

问号表示实现可以证明更弱成本，但MIR baseline必须按保守效果处理；例如non-escaping closure可能不Allocate，证明来自
escape/pass而不是operation name。

## 4. Ownership 与pointer safety

- `Spawn`成功后prepared arguments ownership转移给runtime/new goroutine；
- `RegisterDefer`成功后callee/arguments由defer state保持到执行/丢弃；
- interface/closure/map存储pointer时形成HeapVisible sink；
- `ForeignCall`无明确noescape/pin contract时参数pointer按unknown escape；
- 任一HeapVisible sink不得指向Book 14决定的moving-stack allocation。

这些规则参与escape/root verifier，不等物理helper实现后再猜。

## 5. Version 与验证

v0 未直接提升为 implemented contract；Book 4 根据 implementation evidence 发布了 v1。v1 每项具有 producer MIR test，
deterministic subset 具有 interpreter adapter test，未来 consumer 仍须补双边 test。改变参数语义、edge 或 effect 需要
新 version/ADR；只改变 private helper 实现而不改变 observable contract 不升级 MIR operation version。
