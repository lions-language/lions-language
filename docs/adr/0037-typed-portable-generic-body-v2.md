<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0037：Typed Portable Generic Body v2

> 状态：Accepted / implemented  
> 日期：2026-08-29  
> 决策范围：跨 package generic typed CFG、persistent callee identity 与 importer full monomorphization  
> 前置决策：ADR-0029、ADR-0036、G10-009

## Context

`internal/abi.TypeFor[T]`没有value argument，它从zero `T`开始，把`T`与`*T`装箱为`any`，
调用同包`TypeOf`，通过short-if绑定的`*Type`做非空分支，并在fallback上调用`(*Type).Elem`。
ADR-0036的v1只表达argument/private-global/interface-store，无法不丢语义地编码该body。把
`TypeFor`改成compiler intrinsic会跳过checked body中的call、panic和control-flow contract，也无法成为后续
portable generic body的通用基础。

## Decision

1. 保留export envelope schema v0和`portable-hir-v0/v1`语义；新typed dialect使用独立
   `portable-hir-v2:` canonical payload，旧dialect不重解释新opcode。
2. v2 value全部位于typed local；首批type是type parameter、pointer-to-type-parameter、empty interface
   和persistent exported type key，initializer是none/zero/nil。
3. v2 terminator是interface box、direct/pointer-method call、non-nil branch、return和panic。call使用
   `def-sha256` callee identity，pointer method另带receiver `type-sha256`；不持久化源文本、lookup name
   或session-local ID。
4. codec对schema、local/type/callee reference、initializer compatibility、branch target、reachability、resource
   bound与lowercase exact re-encode fail closed。metadata reader还必须证明exported type/function/method
   identity真实存在且receiver匹配。
5. producer只从finalized checked syntax/semantic fact识别该通用shape：zero local、short-if object
   binding、同一direct callee、typed nil `*T`、checked method selection和两个return必须同时匹配；
   函数名不是识别条件。
6. importer使用concrete type argument构造已验证MIR，保留interface-box normal/panic edge、
   direct/method relocation、non-nil branch和双return。当前production backend只接受已闭合的bool/int
   concrete argument；其他类型必须在object publication前返回`UnsupportedType`，不做zero-value降级。

## Consequences

- `TypeFor`不需compiler-name intrinsic，checked body和persistent callee/type identity共同进入export ABI digest；
- MIR/CodeGen现在有明确empty-interface二字shape、typed interface-box descriptor和external direct/method call
  relocation，但这不等于已经支持通用aggregate generic；
- 后续扩展string/slice/struct/dictionary或新opcode时必须发布可拒绝的新dialect，不能弱化v2
  verifier。

## Acceptance result

- v2 codec的writer-reader-writer逐字节一致，且拒绝错误zero type、dangling local/target、
  method receiver mismatch、unreachable block、unknown version、resource overflow和非canonical hex；
- checked synthetic package同时投影v0 identity、v1 escape和v2 typed-call body，type-parameter alpha rename
  保持ABI digest稳定；
- 两个独立consumer生成同一InstanceKey/MIR hash和byte-exact COMDAT object，ELF各保留两次
  `lions.rt.v0.interface_box`、两次`TypeOf`与一次`(*Type).Elem` relocation；
- 真实`internal/abi` production probe已越过`TypeFor[T]`，新首错为`kindNames` slice-of-string
  package initializer超出Executable HIR，G10-009关闭并转入G10-002/G10-003。
