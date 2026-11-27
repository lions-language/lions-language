<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Go Panic Provider ABI v1

> 状态：Book 10已实现index、two-index slice和byte-slice allocation terminal纵切；源码panic payload与逐帧
> defer/recover由独立的[language-frame provider ABI v1](language-frame-provider-v1.md)闭合，traceback与startup
> publication仍未完成
> 实现锚点：`include/lions/Basic/GoPanicABI.h`、`lib/Basic/GoPanicABI.cpp`、
> `lib/Runtime/GoPanicABI.cpp`、`lib/CodeGen/ProductionBackend.cpp`

## 1. 边界

Go 1.24.6分别把index、slice low/high和make length失败送到runtime panic helper。Lions不复制Go的ABIInternal
machine calling convention，而是固定一个compiler/Runtime都能独立消费的terminal frame：

```text
abi_version | frame_size | reason | flags |
value | bound | runtime_status | reserved
```

v1 symbol为`lions.rt.v1.go_panic(ptr frame) -> noreturn`。record固定40 bytes、8-byte alignment，整数operand为
64-bit；`SignedOperand`说明`value`按有符号Go `int`解释。provider调用不能返回普通CFG。默认Runtime consumer
校验frame后终止进程。源码`panic(x)`不重释本terminal frame，而是进入独立language-frame provider；
bounds/provider failure仍使用这里的noreturn边界。

## 2. Reason与payload

| reason | `value` | `bound` | `runtime_status` |
| --- | --- | --- | --- |
| `Index` | index | length | `Bounds` |
| `SliceLow` | low | high | `Bounds` |
| `SliceHigh` | high | capacity | `Bounds` |
| `MakeSliceLength` | negative length | 0 | `Bounds` |
| `RuntimeStatus` | allocation count | 0 | failing Runtime ABI v0 status |

reader拒绝null、未知version/reason/flag/status、错误exact size、nonzero reserved、与reason不一致的status，以及
没有真实违反对应bound predicate的operand。`RuntimeStatus`只接收当前Object ABI v0的1—14；未来新增status必须
发布兼容的新reader或ABI版本，不能让旧consumer猜测。

## 3. Lowering与当前限制

- index先按unsigned compare覆盖负index和`index >= len`，失败frame保留原signed值；
- two-index slice先检查`high > cap`，再检查`low > high`，从而保持精确reason；
- `make([]byte,n)`在调用allocate helper前检查负长度；helper非零status连同count转交同一provider；
- 上述路径不再发射`llvm.trap`，也不把invalid length转换成巨大`uintptr`交给allocator；
- divide-by-zero、其他aggregate/slice形状、显式panic payload、defer/recover和stack traceback仍走既有未完成路径。

## 4. 双边证据

`stdlib.go-panic-provider-abi-v1`固定layout、五种reason的六条canonical frame并拒绝11条mutation。
`stdlib.string-slice-global`由compiler生成object，再链接独立reference provider；正常路径要求零panic调用，index、
slice high、slice low、negative make length和allocate status分别检查精确frame与terminal exit code，同时反汇编确认
object没有`ud2` trap。
