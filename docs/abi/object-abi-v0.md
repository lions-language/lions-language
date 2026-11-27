<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Object、Type 与 Module ABI v0

> 状态：`book-06-final` 内部 ABI v0；仅覆盖 Linux x86-64 当前验收目标，不是官方 Go binary ABI
> 实现锚点：`include/lions/Runtime/ObjectABI.h`、`Runtime::validateType`、`Runtime::registerModule`

## 1. 这份契约解决什么问题

LLVM 能生成 `{ptr, i64}`，但这还不能回答该值是 string、slice 还是 interface，也不能告诉 runtime 哪些 word
是 managed pointer。Object ABI v0 固定 compiler producer 与 runtime consumer 共同读取的值 shell、type descriptor、
module descriptor 和拒绝规则。Call ABI v0 负责“参数怎么过调用边界”，本契约负责“参数中的对象是什么意思”。

所有 record 都使用 target-native pointer/`uintptr` 和 C++ standard-layout 字段顺序。当前双边 inspector 只在
`x86_64-unknown-linux-gnu` 验收，因此不能把 host layout 外推到 AArch64、Wasm 或跨版本磁盘格式。版本不等于
public ABI 稳定承诺；字段变化必须提升 `object_abi_version` 并保留旧版本拒绝测试。

## 2. 固定值 shell

| 值 | 字段 | x86-64 size | 语义 |
| --- | --- | ---: | --- |
| `String` | `data, length` | 16 | immutable byte view；length 是 byte 数 |
| `Slice` | `data, length, capacity` | 24 | mutable backing-store view；满足 `len <= cap` |
| `EmptyInterface` | `type, data` | 16 | dynamic concrete type 与 direct/indirect payload |
| `Interface` | `itab, data` | 16 | method table 与 concrete payload |
| `Closure` | `code, environment` | 16 | canonical indirect-call entry 与复制后的 capture environment |

空 string/slice 可以使用 null data；非空值不允许 null data。nil interface 是两个字段都为 null；typed nil 的
`type` 非空，因此不能与 nil interface 混同。`TypeDirectInterface` 只允许 size 不超过一个 pointer word 的类型，
其 payload 直接编码到 `data`；其他值由统一 allocator 复制到间接存储。

## 3. TypeDescriptor 与 GC shape

`TypeDescriptor` 的稳定主线为：

```text
identity/version -> kind/flags/size/alignment -> pointer prefix/bitmap
                 -> hash/equal -> methods/fields -> generic origin
```

`type_hash + kind + name + package_path` 构成 v0 type identity。相同 identity 再次注册时，size、alignment 和
pointer prefix 必须一致；冲突 descriptor 返回 `InvalidDescriptor`。descriptor 必须满足：

- `abi_version == 0`，kind/name/alignment 有效，alignment 是 2 的幂；
- `pointer_bytes <= size`，覆盖 pointer prefix 的每个 pointer word 都有一个取值为 0/1 的 bitmap byte；
- comparable 且不是 regular-memory 的类型必须提供 hash/equal function；
- field 的 type 与 `[offset, offset + field.size)` 位于 containing type 内；
- method identity 非 0、name 非空，同一 type 内不重复。

bitmap byte 的 0/1 表示对应 pointer word 是否为 managed pointer。它让第 7 卷 GC 能在不改变语言值 shell 的前提
下替换 allocator，但 v0 没有承诺 stack-map binary encoding、write barrier 或 moving GC 行为。

## 4. ModuleDescriptor 与启动顺序

module record 以 `module_magic`、object/helper version 开始，随后携带 module name、type table、global root ranges、
init function list 和 user-main closure。`Runtime::registerModule` 在修改 registry 前完整校验 magic/version/name、
type/root/init table；`bootstrap` 按注册顺序执行 init。第一次 init failure 会把 bootstrap 置为 terminal failed，后续调用
返回相同 status，不重放已经产生的 init 副作用。`runUserMain` 只在 bootstrap 成功后调用唯一 main。

root range 已包含 begin/bytes/bitmap，但 Book 6 只登记，不扫描。它是第 7 卷的输入，不是“精确 GC 已完成”的证据。
非空 range 必须有 begin；bitmap 必须为每个覆盖到的 pointer word 精确提供一个 0/1 byte。未知 magic/version、
缺失或越界 root bitmap、重复不兼容 type、null init 或多个 user main 都 fail closed，且不提交半个 module。

## 5. 对象操作边界

- `allocate` 检查乘法 overflow、heap limit 和 alignment，分配至少一个 physical byte 并清零；Book 6 runtime
  持有 allocation 直到 `Runtime` 析构，没有回收周期。
- `zero` 使用 descriptor size 清零；`typedCopy` 使用 `memmove`，因此 overlap 有定义。
- string 采用 UTF-8 byte semantics；slice append/copy/reslice 检查 `len/cap` 与 byte-size overflow。
- map 使用自己的 runtime representation，不把 C++ container 或 Go runtime layout 暴露为 ABI。
- reflection view 只读 descriptor 中的 kind/name/field/method，并通过 canonical closure ABI 做 dynamic call；这不等于
  完整 Go `reflect` package。

## 6. 双边验收与迁移

`Book06Test::chapter17` 作为 producer 写出 ABI constant，以及所有 object/helper record 的 `sizeof`、`alignof` 与每个
field `offsetof`，合计 230 项；
`book06_reference_inspector.cpp` 不包含 Lions header，独立重建 record 并写出 consumer 视图。
`run_book06_conformance.py` 要求两份 JSON 完全相等，同时精确比较 21 个 versioned runtime symbol set，并检查 null、
version、size、operation、reserved 五类错误 frame 拒绝。

以下变化必须发布新 object ABI version：值 shell 字段/顺序、descriptor identity/layout、bitmap 含义、module record、
direct-interface 判定。allocator 算法、map bucket 策略或 hash seed 可以在语义与双边输出不变时演进。
