<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Lions Call ABI v0

> 状态：`book-05-final` 已稳定的内部 ABI v0；不是跨版本 public ABI  
> 实现锚点：`codegen::production::CallABI::classify`、`ProductionBackend`  
> 适用目标：`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`

## 1. 契约边界

Call ABI（调用应用二进制接口）回答 caller 与 callee 如何解释同一调用：symbol、参数位置、结果位置、间接传递和
stack 对齐必须双边一致。v0 是 Lions 内部函数 ABI，不承诺与 Go compiler 的 ABIInternal 二进制兼容，也不替代
C ABI。`main`、未来 cgo stub 和系统入口必须经过显式 adapter。

本卷冻结的是分类规则与可测试表示；第 6 卷才稳定复杂对象的机器布局。当前 LLVM lowering 可执行范围是
scalar/pointer、最多两个 scalar result，以及由 LLVM struct value 表示的简单多返回。大 aggregate 已有确定的
`sret`/indirect 分类，但在对象模型完成前不得生成假实现。

## 2. Target fingerprint

分类输入必须来自 `TargetInspector`，至少包含 normalized triple、完整 LLVM `DataLayout`、pointer bits/alignment、
stack alignment、endianness 和 object format。禁止由 host 的 `sizeof(void*)` 推断 target。

| Target | parameter register slots | result register slots | minimum outgoing stack alignment |
| --- | ---: | ---: | ---: |
| x86-64 ELF | 6 | 2 | 16 bytes |
| AArch64 ELF | 8 | 2 | 16 bytes |

这里的 slot number 是 Lions contract 的逻辑编号；真正物理 register 由 LLVM target lowering 按相同 target ABI
实现。object conformance test 必须用反汇编或 reference caller/callee 证明逻辑分类与机器结果一致。

## 3. Symbol encoding

Lions function symbol 以 `lions$` 开头。stable body name 中 ASCII alphanumeric 与 `_` 原样保留，其余每个 byte
编码为 `$HH`（大写十六进制）。例如：

```text
book05/main  -> lions$book05$2Fmain
a$b         -> lions$a$24b
```

编码按 byte 工作，`$` 自身也会转义，因此可逆且不会把 `/`、`-`、`.` 和 `_` 折叠为同一 symbol。第 9 卷把 package
identity、generic `InstanceKey` 和 linkonce/COMDAT 纳入完整 symbol key；在此之前只发布 package-local body。

## 4. Value classification

每个 `ABIValue` 明确 `TypeRef`、size、alignment 与以下 class：

- `Integer`：bool、integer 和已经规范化的 scalar；
- `Pointer`：managed/unsafe pointer 的机器地址值，pointer ownership 不由 ABI class 擦除；
- `Aggregate`：tuple、struct、array 或动态值 shell。

size 为 0、alignment 为 0、空 symbol 或无 target fingerprint 时 fail closed。v0 分类规则为：

1. size 不超过 16 bytes 的 scalar/small aggregate 占一个逻辑 slot；
2. 大于 16 bytes 的 aggregate 传 pointer，location 标为 `Indirect`；
3. register slot 用尽后进入 stack，单值起点按 `max(8, value alignment)` 对齐；
4. outgoing stack 总量向 `max(16, target stack alignment)` 取整；
5. 超过两个结果，或任一 result 是大于 16 bytes 的 aggregate，启用 `sret`；
6. `sret` pointer 占 parameter register slot 0，所有结果 location 标为 `Indirect`；
7. 否则结果依次占 result slot 0、1。

`Indirect` 只说明传址，不授权 callee 保存 pointer、修改 pointee 或跨 safepoint 忽略 root。ownership/effect 仍来自
typed MIR 与 runtime operation contract。

## 5. Multiple return 与 variadic

两个以内的 scalar result 在 LLVM IR 中可以是一个 literal struct value；不能通过 C struct 布局猜测 Lions source
tuple。三个及以上结果统一走 `sret`，caller 提供结果存储。

Go source variadic 在进入本 ABI 前应已规范化为普通参数加 slice shell。`CallSignature::variadic` 只记录 foreign/
adapter 声明事实；production Lions body 不直接依赖平台 C varargs。第 11 卷的 cgo ABI 必须建立单独的 default
argument promotion 与 `va_list` contract。

## 6. Stack、unwind 与 safepoint

- generated function 请求 target unwind table，但系统 unwind table 不等于 Lions panic 协议；
- stack slot 是 call boundary 的临时位置，不能当作稳定 goroutine frame layout；
- `MaySafepoint` call 前后的 managed pointer 由第 7 卷 stack-map ABI 描述；
- tail call、musttail、red-zone、frame-pointer omission、callee-saved 扩展在有 object probe 前均不承诺；
- 未知 calling convention、unknown target 和 declaration/definition mismatch 必须在 object 发布前失败。

## 7. Conformance

Book 5 gate 至少检查：

1. x86-64 八参数样例得到 6 register + 2 stack，stack bytes 为 16；
2. AArch64 对应样例得到 8 register；
3. 两个 scalar result 不使用 `sret`；大 aggregate parameter/result 使用 indirect + `sret`；
4. symbol byte escaping 没有碰撞；
5. O0/O2 caller/callee 结果一致；
6. object symbol、section、unwind 和 debug 信息可由固定 LLVM 工具读取；
7. 无 AArch64 runner 时仍必须完成 layout、ABI、object 与反汇编 smoke，报告明确标记未运行。

任何改变 slot 数量、large aggregate threshold、stack alignment、symbol encoding 或 `sret` 位置的修改都需要新 ABI
version 与 superseding ADR。只改变 LLVM 内部优化 pipeline、且 conformance 输出不变，不升级 call ABI。
