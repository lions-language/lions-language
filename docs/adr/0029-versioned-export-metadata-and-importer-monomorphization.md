<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0029：Versioned Export Metadata 与 Importer Full Monomorphization

> 状态：Accepted  
> 日期：2026-08-28  
> 决策范围：Book 9 persistent package/export identity、imported generic body与跨package instance  
> 前置决策：ADR-0001、ADR-0018—0022  
> 后置决策：Book 9 Lions archive/cache/ActionID；Book 14 code-size/performance threshold

## Context

S3已经把一个多文件source package编译为native object，但consumer仍只能重新读取dependency source。Separate compilation
需要一个与C++ layout、session-local `FileID/ObjectID/TypeID/DefID`无关的export artifact；跨package调用generic function还需要
足够的checked body与constraint fact，使importer能够产生concrete MIR。

Go 1.24.6 unified export data将name/public object、private compiler extension、object dictionary和body分成可重定位元素，linker只
传递被引用的body与private closure；它的reader用shape/dictionary完成实例化。rustc metadata使用stable crate/def-path identity、
versioned header与lazy table，并由`rustc_monomorphize`收集concrete instance、确定性partition和linkage。两者都证明不能只序列化
公开signature；但Lions不得读取或伪装两者的私有binary format。

ADR-0021已经选择package-local full monomorphization作为correctness baseline。当前MIR、verifier、interpreter、CodeGen和runtime
都只理解concrete type，没有dictionary ABI。仅为跨package复用改成Go shape会同时改变runtime和call ABI，且现有corpus没有证明
这种复杂度必要。

## Decision

### 1. Lions-owned export envelope

定义独立`book-09-export-v0` binary envelope。88-byte header固定包含magic `LIONEXPT`、schema version、header size、total size、
payload SHA-256和export ABI SHA-256；随后是固定顺序的canonical record stream。package identity、target fingerprint与runtime ABI
fingerprint属于受digest保护的payload字段。所有integer使用固定little-endian；所有table按canonical key排序；length/count使用受检整数。

v0 record stream包含下列表：

- canonical string/source table；source只保存package-relative path、content digest和byte range，不保存host absolute path；
- dependency table：persistent package identity与其export ABI digest；
- canonical type table；
- object table：package/name/kind/type/constant/method/interface与visibility；
- generic table：type parameter binder、constraint、checked portable HIR body和body-private dependency closure；
- init ABI summary：是否有package globals/init、稳定init entry identity，不复制session init order ID。

reader先验证完整envelope/digest，再读取任何变长record，并在模型重建后验证fingerprint、reference、ABI digest和byte-exact canonical
re-encode。unknown version/kind、target/runtime fingerprint mismatch、dependency ABI mismatch、duplicate key、unsorted encoding、trailing bytes和
dangling reference全部拒绝。v0限制为artifact 256 MiB、单string 1 MiB、每张顶层/嵌套table 1,000,000 record、type graph depth 256；
所有length/count读取前检查剩余bytes与limit。writer与reader共享显式schema record，不使用`reinterpret_cast`、C++ object bytes或
unordered iteration order。

### 2. Persistent definition/type identity

`ExportDefKey`由canonical `PackageIdentity`、object kind、declaration path/name、receiver identity和必要的declaration ordinal组成；它不含
session-local dense ID或source absolute position。重载不存在的普通package object不需要ordinal；`init`和body-local/private closure
使用其export owner下的明确local ordinal。

`ExportTypeKey`是canonical type DAG的SHA-256：basic type使用language-defined code；named/alias type引用`ExportDefKey`；composite type
按kind与字段/element/signature顺序编码；type parameter使用binder depth/index而不是源码名字。因此只重命名`T`为`U`不会改变
generic semantic hash。recursive named type通过先登记stable definition key、后编码underlying edge关闭，不能依赖遍历时`TypeID`。

package export ABI digest覆盖consumer可观察的object/type/constant/method/interface/generic checked-body contract与init ABI summary。
普通private declaration不导出；只有exported inline/generic body实际引用的private definition进入该body的private closure，并仍以owner-local
key隔离，避免把整个package implementation变成public ABI。

### 3. Imported generic strategy

跨package generic继续使用importer full monomorphization：reader重建只读portable typed HIR与已检查constraint/selection fact，importer将
canonical concrete `ExportTypeKey`替换type parameter后生成普通concrete MIR。不得在import时重新做不受约束的name lookup，也不得把
serialized producer `TypeID/DefID`直接装入当前session。

global `InstanceKey`为：

```text
generic ExportDefKey
+ defining package export ABI/body digest
+ canonical concrete type argument keys
+ canonical receiver argument keys
+ instance schema version
```

worklist按完整canonical key排序，same key递归复用同一building state，structural-growth chain使用显式resource limit。每个consumer
可以生成同一instance，但symbol和body必须由InstanceKey确定；LLVM使用`linkonce_odr` + key-named COMDAT折叠B/C中的相同实例。
遇到same symbol但body semantic digest不同必须在link plan前拒绝，不能依赖linker任选一个定义。

v0不定义shape equivalence或dictionary layout。若实验发现full mono无法保持ABI correctness，或必须新增dictionary/runtime argument才
能编译既定corpus，本ADR保持Proposed并暂停请求用户决策；code size或compile time差异只记录，阈值由Book 14决定。

### 4. Ownership and publication

Frontend拥有从finalized semantic artifact投影export model的接口，以及从validated imported model构造semantic view的接口；Build拥有
artifact identity、dependency ABI matching、存储和后续archive/cache封装。Frontend不得include Build record；二者通过Frontend-owned
immutable export DTO/byte artifact交接。

Frontend codec返回owned bytes，不拥有archive/cache路径。importer object仍沿用ADR-0013的atomic object publication；失败不发布新
object。S5 Build archive/cache publication必须先完成writer self-read、digest与byte-exact round-trip，再执行同目录atomic rename；Build
action必须以本次成功result/digest消费产物，不能仅凭旧路径存在判定成功。

## Rejected alternatives

- **直接采用Go unified export data**：违反ADR-0001，也会绑定Go private version、object与runtime dictionary ABI。
- **序列化C++ semantic/HIR对象**：泄漏dense ID、padding、endianness和host ABI，无法安全读取不可信cache/archive。
- **只导出signature，实例化时重读dependency source**：不是真正separate compilation，warm cache也无法禁止dependency source open。
- **producer预生成所有generic instance**：producer不知道未来consumer type arguments，且会把graph completeness变成不可满足假设。
- **现在切换shape/dictionary**：缺少runtime/call ABI与correctness证据，推翻ADR-0021的成本没有收益依据。
- **每个consumer使用strong external symbol**：B/C重复实例会产生duplicate symbol；使用weak但无body digest又会隐藏ODR冲突。

## Consequences

- consumer不读取dependency source即可完成普通import与generic instantiation；
- metadata和instance identity可进入S5 archive及S6 ActionID/cache，而不泄漏session ID或checkout path；
- concrete MIR使既有verifier/analysis/backend不需要dictionary分支；代价是可能增加consumer compile time/object bytes；
- schema修改必须提升version并提供明确reader compatibility，不能重释v0 byte；
- private generic dependency closure与portable body扩大reader攻击面，因此bounds/corruption fuzz是slice gate，不是后补项。

## Acceptance condition

S4必须提供writer→reader→writer byte exact、反序输入exact、type-parameter alpha-renaming semantic hash稳定、unknown version、
truncation、count/string/size/depth limit、digest、target/runtime/dependency ABI、duplicate/noncanonical/dangling reference全部拒绝的机器证据。

跨packagecorpus必须让A定义generic，B/C只消费A metadata且不再读取A source；相同concrete instance的InstanceKey/symbol/body digest
一致，最终link只有一个COMDAT实例并与固定Go 1.24.6结果一致。Debug/Release/Sanitize 的
`book09.slice-04-export-generics`与chapter 05均已通过；S5可以消费v0 bytes，但不得把裸metadata/object称为archive ABI。
