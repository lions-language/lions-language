<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Go Slice Provider ABI v1 / pointer-free make v2

> 状态：Book 10 G10-023/G10-027 production slice clear/copy纵切已闭合；完整slice/GC capsule仍实施中
> 实现锚点：`include/lions/Runtime/SliceABI.h`、`lib/Runtime/SliceABI.cpp`

## 1. v1 Provider与frame

`lions.rt.v1.slice_clear(ptr frame) -> i32 status`使用既有40-byte `ClearFrameV1`，携带Runtime、element
descriptor、data与length。`lions.rt.v1.slice_copy(ptr frame) -> i32 status`使用80-byte `CopyFrameV1`：

```text
offset 0   u32 abi_version = 1
offset 4   u32 frame_size = 80
offset 8   Runtime* runtime
offset 16  TypeDescriptor* element_type
offset 24  Slice destination (data/len/cap)
offset 48  Slice source      (data/len/cap)
offset 72  uintptr* copied
```

frame、descriptor或copied slot为空，version/size不匹配，slice shell非法，或count×element size溢出时返回
非零`abi::Status`；失败时`copied`为0。`runtime == nullptr`选择`defaultRuntime()`。consumer不得猜测其他版本布局。

## 2. pointer-free make v2

compiler 对已经静态证明不含 managed pointer 的元素可调用窄入口：

```text
lions.rt.v2.slice_make_pointer_free(
    Runtime* runtime,
    uintptr element_size,
    uintptr element_alignment,
    uintptr capacity,
    void** result) -> i32 status
```

该入口不携带通用 `TypeDescriptor`，避免 operation-frame dispatch 与 compiler-known shape 的重复验证；
`runtime == nullptr` 仍选择 `defaultRuntime()`。size 必须非零，alignment 必须是可由 object ABI 表示的 2 的幂，
`size * capacity` 必须可由 `uintptr` 表示，result slot 不得为空。失败清空 result。成功仍经
`Runtime::allocatePointerFree` 进入 managed Heap，所以 heap-limit、zero initialization、active-mark black
allocation、collection/reclaim、失败回滚与统计语义不变。pointer-bearing 或无法静态证明 shape 的 make 不得调用此入口。

production CodeGen 还允许更窄的 bounded stack backing：仅限 pointer-free、intraprocedural 证明 slice shell 不返回、
不被 heap/global/closure/interface/unknown call 持有，且 allocation block 不在 CFG cycle 中的 make。单次最多
`4096` bytes，每个函数最多预留 `16 KiB`；运行时容量超过阈值时走上述 v2 managed fallback。任何元素地址逃逸、
slice shell 逃逸、循环内 allocation 或证明不完整都会 fail closed 到 Heap。该优化不改变 Go 可观察的
len/cap/zero/alias/bounds 行为；栈 backing 不含指针，因此不会形成 heap-to-stack managed pointer 边。

这里的“对齐 Go”是指逃逸决定栈/堆、pointer-free 与 pointer-bearing 路径分离的设计方向，不表示实现边界完全相同。
冻结的 Go 1.24.6 在 `escape.HeapAllocReason` 中要求 make-slice 的 capacity 是 small integer constant；非编译期常量会以
`non-constant size` 回退 Heap，`walkMakeSlice` 只把已标记 `EscNone` 的 make 改写成固定长度栈数组。Lions 的 bounded
stack backing 则允许运行期 capacity，但必须同时通过上述逃逸/CFG 证明和 `4096`-byte guard，超限立即回退 managed
provider。因此它是面向所有满足条件 slice 的通用但更激进的优化，不是 `SliceWork`、函数名或 `n=64` 的 workload
特判；若后续要求与 Go 1.24.6 的 placement 边界严格一致，应禁用运行期容量栈路径，而不能把当前行为描述成等价实现。

## 3. Copy与GC语义

成功时`copied=min(len(destination),len(source))`。pointer-free descriptor使用`memmove`快路径；pointer-bearing
descriptor根据地址重叠关系选择前向或后向遍历，并对每个元素调用同一Runtime的`typedCopy`。因此copy保持Go的
overlap语义，同时managed destination在marking期间遵循既有bulk write barrier；不能用裸`memcpy/memmove`绕过
descriptor pointer bitmap。

compiler对scalar expanded append继续使用element-width-aware memmove；aggregate/pointer-bearing expanded append
的tail与非byte builtin copy生成`SliceCopy.v1` MIR runtime terminator。grow prefix仍使用冻结的v0 per-element
`TypedCopy`，本ABI不重释其frame或void返回约定。任一v1非零status进入`go-panic-provider-v1` RuntimeStatus边。

production append 的 capacity 由 compiler 生成的通用 grow 冷边决定，不由 v2 allocation provider 猜测。当前规则与
Go 1.24.6 `nextslicecap` 同方向：旧 capacity 小于 256 时倍增；更大时反复执行
`newcap += newcap/4 + 192` 直至覆盖 new length；expanded append 的 new length 超过 double-cap 时直接取 new length，
算术溢出回落到不小于 length 的合法值。`RuntimeOp::Allocate` 必须分别携带 length 与 capacity，不能将二者都绑定为
new length，否则连续 append 会退化为逐次分配。容量足够的 reuse 边是 compiler 标记的 likely fast path，但判断只依赖
运行期 len/cap，不得读取函数名、循环次数或 workload 常量。

所有可触发 allocation/GC 的 grow slow path 仍受 physical/semantic stack-map 契约约束。稳定 patchpoint ID 对应的
`experimental.stackmap` marker 必须带 `noduplicate`；优化器复制同一 ID 时，Runtime parser 必须继续 fail closed，
不能接受重复记录或默默选择其中一个。

## 4. 双边验收

`stdlib.slice-clear-provider-abi-v1`冻结40/80-byte布局，验证scalar min-length、pointer-bearing双向overlap、nil/empty，
以及7条clear、9条copy和5条pointer-free make mutation；make 覆盖 overflow、heap limit、active marking 和 reclaim。
`stdlib.string-slice-global`锁定普通 allocate 与 v2 pointer-free make relocation，link-run 验证小型 non-escaping
make/append 使用栈、元素地址逃逸使用 Heap、超过4 KiB使用managed fallback，并继续覆盖双向overlap、builtin copy和
provider-status panic；object不得包含`ud2`。`book10.slice-06-capsule`同时锁定冻结 production capsule 的两类
allocation provider。

`book12.m04-slice-growth-production`额外锁定production O2对象的`3→6`、`256→512`、`512→832`容量跳变、nil
slice追加64项只产生7次allocation、回收后live bytes为0，并验证physical stack map中的7个patchpoint ID全部唯一。

这些证据不关闭B10-W001/W003，也不宣称root publication、concurrent-mark production workload、完整interface/
aggregate copy或slice capsule已经完成。
