<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# GC Stack-map / Safepoint Candidate v0

> 状态：Book 7 candidate；不是 public stable ABI  
> Producer：MIR liveness + CodeGen  
> Consumer：runtime stack walker、GC 与 copying-stack adjuster

## 两层记录

Book 7 不把 LLVM 的 target-specific location record 重新包装成另一份“看起来跨目标”的位置格式。object 同时携带：

1. `.llvm_stackmaps`：LLVM 生成的 physical record，包含 register、direct、indirect、constant location；
2. `.lions.stackmaps`：Lions 生成的 semantic side table，包含稳定 `patchpoint_id`、`function_id`、MIR
   `safepoint_id`、direct/interior root identity 及 location ordinal。

runtime 先分别验证 version、长度、计数、唯一 ID 和 location bounds，再按 `patchpoint_id` 做 exact join。缺任一侧、未知
version、重复 ID、越界 root range 或缺少 interior base 都 fail closed；不得退回 conservative stack scan。

## `.lions.stackmaps` v0

所有整数使用 target little-endian 编码。本卷 primary target 是 Linux x86-64；AArch64 little-endian 只做 object smoke。

```text
StackMapHeader  24 bytes: magic, version, header/site size, site/root count
StackMapSite    32 bytes: patchpoint/function/safepoint identity, root subrange
StackMapRoot    16 bytes: local/base identity, physical location ordinal, kind/flags
```

固定值由 `include/lions/Runtime/GCABI.h` 的 consumer declaration 表达；CodeGen 必须保有独立 producer declaration，
以双边 object test 检测字段、offset、ordinal 或 version 漂移，不能通过 compiler 链接 runtime 来共享实现。

producer declaration 位于 `include/lions/CodeGen/GCMetadata.h`。它用显式 little-endian append 生成 bytes，不对 host
struct 做 `memcpy`；unit bilateral gate 将结果交给 Runtime parser，确认两个独立声明当前没有 wire drift。

`Direct` root 的 `base_local_id=0`、`base_location_index=0xffff`。`Interior` root 必须携带 nonzero base local 和有效
base location；copying stack 与未来 moving heap 均不得从数值范围猜 base。

location ordinal 按 safepoint root 顺序进行 first-use 分配；interior root 的 base 即使不是独立 live root，也必须追加为
LLVM stack-map operand。`0xffff` 是 base 的 no-location sentinel，因此该 ordinal 可以表示 direct root 自身的位置，但不能
用作 interior base location。base 同时作为独立 root 出现时复用 ordinal 并设置 `RootBaseAlsoLive`。

## Stable ID v0

`function_id` 和 `patchpoint_id` 使用固定 64-bit FNV-1a 输入序列，整数均按 little-endian 喂入 hash：

```text
function_id = H("lions.gc.function.v0", 0x00,
                package_owner:u64, definition:u32, body:u32,
                byte_length(stable_name):u64, stable_name bytes)

patchpoint_id = H("lions.gc.patchpoint.v0", 0x00,
                  function_id:u64, mir_safepoint_id:u32)
```

hash offset basis 为 `14695981039346656037`，prime 为 `1099511628211`，每次乘法按 `uint64_t` 截断。结果若为 `0` 或
`UINT64_MAX`，先 xor `0x9e3779b97f4a7c15`；仍为 sentinel 时使用 `1`。MIR revision 不属于 identity：同一
owner-qualified body 与 safepoint 在重新分析后保持 ID 不变；producer 仍要求输入 liveness revision 与当前 body 精确匹配，
以拒绝 stale analysis。单个 artifact 内任何 safepoint 重复或归一化后的 patchpoint collision 都 fail closed。

## 稳定性边界

v0 只冻结 Book 7→8 的 candidate wire identity 和 fail-closed 规则，不冻结 scheduler-integrated PC lookup、signal/syscall
transition、channel wait-node stack pointer 或 public plugin ABI。第 8 卷用真实 goroutine/sudog/preemption 反向验证后，
可以提升 version 并替代此候选；不得静默改变 v0 字段语义。

## LLVM v3 consumer 证据

本地 LLVM checkout `../llvm/llvm-project` 的 revision
`dad32c83e5248803030a8600d6f3e822f58fbdd3` 是 Runtime consumer 的 primary source evidence：

- `llvm/docs/StackMaps.rst` 固定当前 version 3，以及 16-byte header、24-byte function record、12-byte location、
  4-byte live-out 和 8-byte record alignment；
- `llvm/lib/CodeGen/StackMaps.cpp::emitCallsiteEntries` 证明 location table 后与 record 末尾都由 emitter 补齐到
  8-byte alignment，reserved/padding bytes 为零；
- `llvm/lib/CodeGen/StackMaps.cpp::emitFunctionFrameRecords` 证明每个 function 的 `RecordCount` 按输出顺序划分后续
  records；
- 文档明确 LLVM 透传 ID 而不检查 uniqueness，因此 Lions consumer 必须额外拒绝 zero、`UINT64_MAX` 和 duplicate
  patchpoint ID。

Book 07 primary target 只解析 little-endian Linux x86-64 section；big-endian 与 32-bit 不在 v0 acceptance 范围。

`llvm/lib/Target/X86/X86RegisterInfo.td` 在同一 revision 声明 RBX 的 DWARF number 为 3、RBP 为 6。Book 07 walker
fixture 用这两个真实编号覆盖 `Register`、`Direct` 与 `Indirect`，并把 semantic interior root 的 resolved value/base
作为一条 `ResolvedStackRoot` 保留；不得在 walker 后丢失 base relation。

## LLVM intrinsic producer 证据

同一 LLVM revision 的 producer primary evidence：

- `llvm/include/llvm/IR/Intrinsics.td` 声明 `experimental_stackmap` 为 `void (i64, i32, ...)`，ID 与 shadow bytes 均为
  immediate argument；
- `llvm/docs/StackMaps.rst` 规定 bare stack map 的 shadow 可为 0、LLVM 原样透传 ID 但不检查唯一性，并保持 runtime
  所依赖的 location operand 顺序；
- `llvm/lib/CodeGen/SelectionDAG/SelectionDAGBuilder.cpp::visitStackmap` 将 ID/shadow 直接降为 target constant，再从第三项
  起按原序追加 live values；
- 文档与 lowering 都区分“直接传 alloca 得到 slot address 的 `Direct` location”和“传 pointer value 得到
  `Register`/spill `Indirect`”。Lions 因而在 marker 前从 MIR local slot 显式 load managed pointer，不能把 alloca 当作 root
  value 传入。

3C2 的 x86-64 O0/O2 object gate 已证明 `.llvm_stackmaps` v3 各有一个 record，stable ID 与 producer plan 相同，三项
direct/interior/base 均为 pointer-sized `Register` 或 `Indirect`；semantic object section 留给 3C3。
