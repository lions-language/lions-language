<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Go Map Provider ABI v1-v7

> 状态：Book 10冻结make/length/delete/clear、stable range v1与mutation-safe range v2；Book 12追加stack make、direct
> length以及无frame的v3/v4/v5 production fast ABI；v6只供编译器证明的caller-owned map使用，旧symbol与布局不重释
> Book 12 post-v2 R4 追加 sized stack make v4、按值 no-range assign 和 fixed-word lookup v7。
> 实现锚点：`include/lions/Runtime/MapABI.h`、`lib/Runtime/MapABI.cpp`

## 1. Provider与frame

`lions.rt.v1.map_make(ptr frame) -> i32 status`接收40-byte、8-byte aligned的`MakeFrameV1`：

```text
offset 0   u32 abi_version = 1
offset 4   u32 frame_size = 40
offset 8   Runtime* runtime
offset 16  TypeDescriptor* key_type
offset 24  TypeDescriptor* value_type
offset 32  Map** result
```

frame、key/value descriptor或result slot为空，version/size不匹配，或descriptor不可用时返回非零
`abi::Status`；consumer不得猜测其他版本布局。`runtime == nullptr`选择`defaultRuntime()`。成功时result非空，
map由所选Runtime持有，调用方不拥有或释放该对象。

同布局的`lions.rt.v2.map_make(ptr frame)`把ownership改为Runtime Heap中的managed handle，并由finalizer恰好析构一次；
v1继续表示native/manual-lifetime consumer合同。生产编译器对无法证明不逃逸的map使用v2 managed make。

其余provider继续使用同一version/status规则：

| symbol | frame | 字段（8-byte alignment） |
| --- | ---: | --- |
| `lions.rt.v1.map_length` | 32 | header 8、`Runtime*` 8、`Map*` 8、`uintptr_t* result` 8 |
| `lions.rt.v1.map_delete` | 32 | header 8、`Runtime*` 8、`Map*` 8、`const void* key` 8 |
| `lions.rt.v1.map_clear` | 24 | header 8、`Runtime*` 8、`Map*` 8 |
| `lions.rt.v1.map_range_next` | 56 | header 8、`Runtime*` 8、`Map*` 8、`uintptr_t* cursor` 8、`void* key` 8、`void* value` 8、`bool* valid` 8 |
| `lions.rt.v2.map_range_next` | 56 | 与v1字段offset相同，但version固定为2且cursor表示logical-entry sequence |

length/delete/clear对nil map分别返回0/no-op/no-op。range要求cursor与valid slot非空；非nil map还要求其非零宽
key/value output可写。第一次调用以`cursor=0`开始；每次成功返回一项时更新cursor并置`valid=true`，耗尽或nil map
置`valid=false`。调用方可以在任意一次成功后直接丢弃整数cursor，不存在iterator destroy或heap lifetime。

### 1.1 非逃逸stack make

Book 12追加以下caller-storage ABI：

```text
lions.rt.v1.map_make_stack(Runtime*, TypeDescriptor* key, TypeDescriptor* value,
                           void* storage, Map** result) -> i32
lions.rt.v2.map_make_stack(Runtime*, TypeDescriptor* key, TypeDescriptor* value,
                           void* storage, Map** result) -> i32
lions.rt.v1.map_destroy_stack(Map*) -> void
```

`storage`是provider拥有布局的opaque区域，固定为1024 bytes、16-byte alignment；consumer不得读取、复制或推断其内部
offset。当前provider在其中共置map handle、实现对象、首个8-slot regular group和range position。超过首组容量时可提升到
现有动态表；opaque区域大小不是map容量上限。

v1入口完整验证descriptor和key comparable语义，适合独立consumer。v2入口只接受编译器生成的静态descriptor：它仍校验
空参数和storage alignment，但依赖CodeGen已建立的descriptor可信性，不重复完整动态验证。v2不是放宽公开descriptor合同的
通用入口，未知或外部descriptor必须使用v1/managed make。

生产CodeGen只有在MIR内证明allocation不在循环中、handle及其直接local alias既不作为参数/返回值/地址/聚合成员发布、也
不进入未知call/channel/select，且所有使用都属于map lookup/assign/length/delete/clear/range时才选择v2 stack make；任一条件
不明即fail closed到managed v2。CodeGen在正常return和panic出口逆序调用destroy，未成功构造的active slot保持nil。该证明也
排除了外部并发访问，因此placement-owned map可省略heap map所需的原子concurrent-use协议；这不是对可逃逸map并发语义的
改变。pointer-bearing entry超出或不适用regular representation时仍走registered-root/typed-copy路径，不能因handle在栈上而
绕过GC。

post-v2 R4 增加 `map_make v3` 的 48-byte frame（末尾 `uintptr_t hint`），以及以下可信 descriptor 的 caller-storage 入口：

```text
lions.rt.v3.map_make_stack(Runtime*, TypeDescriptor* key, TypeDescriptor* value,
                           uintptr_t hint, void* storage, Map** result) -> i32
lions.rt.v4.map_make_stack(Runtime*, TypeDescriptor* key, TypeDescriptor* value,
                           uintptr_t hint, void* storage, uintptr_t storage_bytes,
                           Map** result) -> i32
```

v3 stack storage 仍为 1024 bytes；v4 接受至少 1024 bytes、16-byte aligned 的 opaque backing。编译器通常为
hinted map 预留 8192 bytes，但每函数所有 map backing 合计最多 16384 bytes；大预留放不下时尝试 1024-byte
handle，连 handle 也放不下则使用 managed make。table 装不下时 provider 保留动态 storage fallback，hint 不保证零分配。
hint 表达式仍求值，运行时负整数规范为零，与 Go makemap 的 hint 合同一致。

局部 map 可以包含另一张局部 map，但 owner 必须在 MIR 构造顺序中更晚，且实际选中 stack placement。
CodeGen 先为 owner 分配预算，再考虑 child，退出时逆构造顺序清理。不能仅凭 owner 的“不逃逸候选”证明，把
stack child 放进最终采用 managed lifetime 的 owner。函数 slice backing 另有独立 16-KiB 限额，二者不是总 frame 大小。

## 2. 与v0 operation的连续性

创建结果继续交给冻结的`lions.rt.v0.map_lookup`和`lions.rt.v0.map_insert`，本ABI不重释它们的
`OperationFrameHeader`、ordinal或status。lookup对nil map返回zero value/`found=false`；insert对nil map返回
`NilMapAssignment`。key必须comparable；descriptor、hash/equality、concurrent-use或allocation失败保持
Runtime `abi::Status`，production lowering把非零status转交`go-panic-provider-v1`的RuntimeStatus路径。

冻结的`lions.rt.v0.map_iter`不用于production range：它会把`unique_ptr<MapIterator>`释放为裸指针，而v0 frame没有
destroy操作，不能形成可验证的owner/lifetime合同。v1 range直接扫描Runtime map slot，以map seed选择旋转起点；
一个稳定slot表中每个物理slot最多访问一次，因此无顺序保证但不会重复，且map在range开始前完成的growth可正常遍历。

v2不改变v1 frame：每个新entry取得不因growth/rehash改变的单调sequence，cursor表示下一条允许观察的sequence。
delete-before-visit会省略entry，update保留原sequence并返回最新value，新insert使用更大sequence且可以在本次range被观察；
clear后reinsert也不会重复旧entry。sequence耗尽返回`Overflow`，不回绕成已访问identity。

Runtime map slot持有稳定地址的entry对象，entry内key/value managed allocation各自注册strong root。rehash只移动entry
owner，不移动root slot；insert/update经过typed-copy/write-barrier，delete、clear和map析构注销root。

## 3. Book 12 direct ABI v2-v6

Book 12只追加symbol，不修改v0 operation frame或v1/v2 provider：

```text
lions.rt.v2.map_length(Map*) -> uintptr_t

lions.rt.v3.map_lookup(Runtime*, Map*, const void* key, void* value, bool* found) -> i32
lions.rt.v3.map_assign(Runtime*, Map*, const void* key, const void* value) -> i32
lions.rt.v3.map_range_next(Runtime*, Map*, uintptr_t* cursor,
                           void* key, void* value, bool* valid) -> i32

lions.rt.v4.map_lookup_regular(Map*, const void* key, void* value, bool* found,
                               uintptr_t key_size, uintptr_t value_size) -> i32
lions.rt.v4.map_assign_regular(Map*, const void* key, const void* value,
                               uintptr_t key_size, uintptr_t value_size) -> i32
lions.rt.v4.map_lookup_interface(Map*, const void* key, void* value, bool* found,
                                 uintptr_t key_size, uintptr_t value_size) -> i32
lions.rt.v4.map_assign_interface(Map*, const void* key, const void* value,
                                 uintptr_t key_size, uintptr_t value_size) -> i32

lions.rt.v5.map_lookup_fast64(Map*, uint64_t key, void* value, bool* found,
                              uintptr_t value_size) -> i32
lions.rt.v5.map_assign_fast64(Map*, uint64_t key, const void* value,
                              uintptr_t value_size) -> i32
lions.rt.v5.map_lookup_faststr(Map*, const void* key, void* value, bool* found,
                               uintptr_t value_size) -> i32
lions.rt.v5.map_assign_faststr(Map*, const void* key, const void* value,
                               uintptr_t value_size) -> i32

lions.rt.v6.map_lookup_fast64_trusted(Map*, uint64_t key, void* value,
                                      bool* found, uintptr_t value_size) -> i32
lions.rt.v6.map_assign_fast64_trusted(Map*, uint64_t key,
                                      const void* value, uintptr_t value_size) -> i32
lions.rt.v6.map_delete_fast64_trusted(Map*, uint64_t key) -> i32
lions.rt.v6.map_lookup_faststr_trusted(Map*, const void* key, void* value,
                                       bool* found, uintptr_t value_size) -> i32
lions.rt.v6.map_assign_faststr_trusted(Map*, const void* key,
                                       const void* value, uintptr_t value_size) -> i32

lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range(
    Map*, uint64_t key, uint64_t value) -> i32
lions.rt.v7.map_assign_fast64_trusted_native_pointer_no_range(
    Map*, uint64_t key, void* value) -> i32
lions.rt.v7.map_lookup_fast64x64(Map*, uint64_t key, uint64_t* value, bool* found) -> i32
lions.rt.v7.map_lookup_fast64x64_trusted(
    Map*, uint64_t key, uint64_t* value, bool* found) -> i32
```

v2 length直接返回size，nil map返回0，不创建frame/status/panic边。production `len(map)`选择该入口；冻结v1 frame入口继续供
既有consumer使用。

v3只消除固定operation frame。`Runtime* == nullptr`仍选择`defaultRuntime()`，status、nil map、zero-on-miss、range
logical sequence以及panic边保持v0/v2语义。`cursor`、`valid`或lookup的`found`为空返回
`InvalidOperationFrame`。

v4是带动态复核的窄入口。CodeGen只在key/value静态形态满足条件时发出它；Runtime还必须确认实际map representation、
descriptor size和key动态形态与证明一致。不一致时回落map owner的v3等价descriptor路径，不能用调用方传入的size重释真实
descriptor。`regular`入口限于默认字节语义的pointer-free bool/int/uint及无padding递归aggregate；float、自定义
hash/equal、pointer-bearing或未知shape不进入该路径。`interface`入口只加速可直接表示且pointer-free的bool/int/uint
dynamic key；nil interface也可紧凑表示。遇到indirect payload、pointer、float、string或其他dynamic shape时，assign先回落
通用路径并将已有紧凑表提升为root-aware representation。

v4成功后仍执行相同concurrent-use检测、3/4 load boundary、delete/tombstone、range identity与zero-on-miss规则。紧凑
representation可以用control fingerprint替代常驻full hash，但fingerprint只允许筛选候选，最终必须执行符合语言语义的key
比较；特别是float aggregate的`+0/-0`相等与NaN非自反语义不得退化成`memcmp`。

v5是带Runtime复核的编译器类型专用入口。静态key为64-bit `Int`、key/value均满足regular条件且LLVM key确为`i64`时使用
fast64，key按值传递并走固定64-bit hash/equality probe。静态string key、value满足regular条件时使用faststr；provider按
string bytes计算hash并比较内容，不按shell地址判断语言相等性。Runtime必须再次确认实际map representation、key shape和
value size；不匹配返回`InvalidDescriptor`，不得把按值key地址或string shell错误回落为另一种descriptor key。string backing
若位于Runtime托管arena，表内稳定root cell必须注册strong root；literal/native backing不伪造托管root。grow只搬运root cell
指针，delete、clear和析构注销root，active-mark insert仍经过barrier。

v6 trusted入口只允许production CodeGen在同一个MIR escape/alias闭包已证明map由 `map_make_stack v2/v3/v4` 构造、不会发布且descriptor
静态匹配时发出。它省去重复descriptor、representation、value-size和并发访问复核，并把lookup/assign/delete直接降到相应
fast64/faststr操作；仍返回 `i32 status`，保留 grow/allocation/typed-copy 失败的 panic 边。任一alias进入参数、返回值、取址、aggregate、未知call、
channel/select或其他不支持用途，就必须fail closed到v5/v4/v3。v6不是给外部consumer使用的“unchecked”公共ABI，也不改变
可逃逸map的并发访问或GC合同。这些分流均由类型与ownership证明驱动，不依赖函数名、benchmark case、entry数量或key值。

其他整数宽度、aggregate、interface、pointer-bearing或未知shape分别继续走v4或v3。

### 3.1 v7 fixed-word 与 no-range 证明

word lookup 只用于 8-byte regular key 和 8-byte value，值可以是 scalar bits 或一个 pointer/map handle。
非 trusted 入口校验 representation 和大小，保留 `ReadAccess` 并发检测；nil map 或 missing key 输出零和 false，
缺失输出 slot 返回 `InvalidOperationFrame`，不匹配 descriptor 返回 `InvalidDescriptor`。trusted 入口依赖上述
caller-owned、非 nil、descriptor 匹配和有效输出 slot 证明，省去这些复核。

pointer-free no-range assign 额外要求 value 正好 8 bytes 且函数 MIR 中没有 `MapRangeNext`；native-pointer
no-range assign 还要求 value 是编译器实际选中的 stack map。两者按值传参，插入时 sequence=0，不创建 range position。
出现任何 map range 时整函数保守禁用这两条 assign。它们不能用于外部 map 或未知 pointer；托管 pointer value
继续走 root-aware v6/generic。update/delete/clear/grow 必须兼容 sequence=0，不能据此扩大 pointer-bearing trusted delete。

root-aware v6 在 native→managed 更新时注册新 root，typed-copy 失败后撤销该新 root并保留旧值；失败插入不消耗
range sequence。grow 只迁移原有 managed roots，native value 不新增 root；所有 replacement roots 成功后再发布
range positions。managed→native 更新、delete/clear 和析构继续释放对应 root。

## 4. 当前production边界

Book 10当前Executable HIR只发布checked scalar key/value map shape。range source只求值一次，HIR显式保留
header/body/post/exit CFG；一个binding取得key，两个binding取得key/value，break离开，continue回到next。
MIR `MapRangeNext.v2`精确携带map和cursor/key/value/valid destinations；Book 12 production LLVM lowering对range调用v3
direct provider；可逃逸的64-bit int/string lookup/assign调用v5，已证明caller-owned的对应操作调用v6 trusted，对其余已证明
regular/interface形态调用v4，对未知shape调用v3，并把
可能返回的非零status送入Go panic RuntimeStatus。length走无status v2；旧v1/v2 frame继续保留供已有consumer使用。

v2已冻结range期间insert/delete/update/growth/rehash和pointer-bearing value entry root；v1仍只承诺stable slot表。
Book 10关闭了map handle GC lifetime、interface/aggregate key、deterministic stress与B10-W002 checksum capsule；Book 12的
stack/v2 length/v3/v4/v5/v6只改变满足证明条件的ownership、调用和representation成本，不扩大语言能力集合。未表示shape仍在object publication前fail
closed。

## 5. 双边验收

`stdlib.map-provider-abi-v1`固定40/32/24/56-byte全部字段offset，执行managed/stack make→insert→lookup、v1/v2
length/delete/clear、nil/early-stop、40项stable growth、v2 mutation/rehash、v3 direct、v4 regular/interface、v5 fast64/faststr、
v6 trusted fast64/faststr、string/interface compact-to-root-aware提升与pointer/string-root STW/delete/clear lifetime，并拒绝43条非法输入。Book 6 map测试另固定自定义hash回调的reentrant
concurrent-use检测，以及float aggregate的`+0/-0`和NaN语义。
`stdlib.string-slice-global`从Go源码生成13个map body，其中6个range body在ELF中固定11条v3 range relocation，普通
int lookup/assign按ownership分别固定v5与v6 trusted relocation，另固定3条stack-make v2和7条direct-length v2 relocation且无`ud2`；link-run覆盖key/value、仅key、nil、break、continue、12项
构造、range内delete/update/insert和status panic。既有
`stdlib.internal-coverage-rtcov-production-probe`继续验证map make/lookup/insert、duplicate与aggregate-global写回。

`book12.m02-small-map-production`另外固定4个非逃逸0/1/8/9-entry source body，要求4条stack-make v2、23条v6 trusted
fast64 assign、4条trusted lookup、4条trusted delete、4条direct length、8条v3 range relocation，验证更新、miss、delete、首组到动态表提升、range checksum、
零managed allocation和最终live=0。Debug、Release、Sanitize使用同一production source→O2 object→真实Runtime路径。
