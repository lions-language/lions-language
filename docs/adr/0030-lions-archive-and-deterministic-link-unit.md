<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0030：Lions Archive 与 Deterministic LinkUnit

> 状态：Accepted  
> 日期：2026-08-28  
> 决策范围：Book 9 package archive、member identity/publication、LinkUnit/object/init ordering  
> 前置决策：ADR-0013、ADR-0022、ADR-0029  
> 后置决策：Book 9 ActionID/cache/tool trace；Book 12 additional build modes

## Context

ADR-0029 已冻结 export metadata 与 importer full monomorphization，但 `.lexp` 和若干 `.o` 仍是彼此独立的裸文件。consumer 需要一个
versioned package artifact，能在不读取 dependency source 的情况下同时得到 export ABI、target object、generic instance 与 runtime/init
需求；Build 还需要先校验完整 artifact，才能把 object 交给 LLD。

Go 1.24.6 package archive 使用 ar container，把 `__.PKGDEF` 与 `_go_.o` 放在确定成员中；`cmd/pack` 在可复现路径把 mtime/uid/gid
置零，archive reader 顺序解析并对 truncation/corruption 分类。rustc rlib 也是 ar archive，优先放 metadata wrapper/rmeta-link，再放
crate object 和 native member，consumer 可先定位 metadata、最终仍把相关 object 交给平台 linker。这两者证明 metadata/object 必须共享
一个可枚举 artifact，也证明 member 顺序和 metadata-first lookup 有实际价值；它们的私有名字、object wrapper与binary layout都不是
Lions ABI。

Lions 当前只承诺 ELF x86-64 primary target，并通过 ADR-0013 的 atomic object publication和 Book 5 的受控
`clang++ -fuse-ld=lld` seam链接。现在直接采用platform ar会把long-name/index/timestamp变体和tool版本引入Lions archive identity，也无法在
linker读取前强制验证每个member digest、export ABI与runtime fingerprint。

## Decision

### 1. Lions-owned `.lia` v0

定义 `LIONLIA\0` binary envelope，不读取或伪装 Go `.a`/rustc `.rlib`。固定header包含schema、header/total/manifest size、manifest
SHA-256与整个content SHA-256。manifest与member integer均为little-endian；所有string为checked length-prefix；manifest之后按directory
顺序紧邻保存member bytes，不保存host absolute offset、mtime、uid/gid、mode或C++ object bytes。

canonical manifest包含：

- package identity、target/runtime fingerprint、export ABI digest；
- direct dependency package identity/export ABI digest；
- sorted runtime feature与stable init entry identity；
- member directory：canonical relative name、kind、size、SHA-256。

member kind v0 包含export metadata、primary target object、generic instance object与debug/auxiliary object。一个archive必须恰有一个export
metadata和一个primary object；同kind/name不得重复。metadata必须由ADR-0029 reader通过，且其package/target/runtime/dependency/ABI与archive
manifest一致；所有object member必须具备目标object magic。member按kind/name排序，输入反序不得改变archive bytes。

v0限制artifact 512 MiB、manifest 16 MiB、单member 256 MiB、单string 1 MiB、member/dependency/feature/init各最多100,000项。reader在
分配或slice前检查count、size、剩余bytes和SHA-256；unknown version/kind、total/manifest mismatch、duplicate/missing member、digest错误、
trailing bytes、path traversal、metadata mismatch全部fail closed。decode后必须canonical re-encode byte exact。

### 2. Atomic publication and inspection

Build codec先在内存完成encode→decode→encode self-check，再在目标同目录创建unique temporary、完整写入并flush，最后atomic rename。任何
失败移除temporary且不替换目标；success result返回content digest和已验证member inventory。仅存在旧path不构成本次action成功。

inspector只从validated model生成stable text/JSON；不得调用system `ar`猜测Lions格式，也不得在inspection时提取member到当前目录。

### 3. LinkUnit

`LinkUnit`输入是canonical PackageGraph、validated `.lia` models与root/main object。它必须：

1. 要求每个package identity唯一且graph dependency ABI与archive manifest一致；
2. 按stable topological order排列dependency archive，再按member kind/name排列object；
3. 把dependency init entry排在dependent之前，同package保持metadata中的stable顺序；全部package init先于user main；
4. 以content digest命名materialized object，目标目录由caller显式提供，永不直接使用不可信member path；
5. 生成immutable `LinkPlan`：target、ordered object、ordered init identity、runtime feature union、tool argv logical input与预期output。

S5使用已固定的`clang++ -fuse-ld=lld`作为受控external tool seam；不经shell、不搜索ambient library、不把checkout path纳入artifact identity。
S6再把tool path/version/env whitelist纳入ActionID和trace，S9再把同一plan接到`lion build/run`，不得另建CLI-only link planner。

相同COMDAT InstanceKey可出现在不同archive object中，由ADR-0029的symbol/body digest规则去重；same symbol/different semantic digest必须在
LinkPlan形成前拒绝，不能依赖linker选择。

### 4. Scope of init/main closure

S5冻结init identity/order与LinkPlan，不宣称已经拥有Book 10统一Runtime启动。pure-language fixture可由受控startup harness按plan调用已导出
init entry和user main，证明dependency/package/main顺序；runtime registration object与完整source `main`启动在统一runtime ABI具备后沿同一
plan扩展。测试harness不能改变或重算init order。

## Rejected alternatives

- **直接使用Go `.a`/`__.PKGDEF`**：违反ADR-0001并绑定Go private export/object版本。
- **把`.lia`定义为普通ar/rlib别名**：platform archive index、long name、metadata wrapper与tool版本会进入协议，reader也无法先验证所有member。
- **zip/tar package artifact**：通用格式仍需额外canonical timestamp/path/compression profile；压缩炸弹扩大reader攻击面，v0无收益。
- **只缓存object，metadata另找路径**：无法形成单一content identity，容易混合不同build的ABI/object。
- **把archive直接整包传给LLD**：Lions metadata不是linker member，且无法在link前实施dependency ABI/runtime/member policy。
- **LinkUnit按调用者输入顺序**：使duplicate/weak resolution、init与artifact bytes依赖filesystem或hash iteration。

## Consequences

- S6 ActionID/cache可以把一个archive content digest作为dependency artifact输入，而不重新散列source；
- metadata-first、member digest和canonical re-encode扩大一次读取成本，但避免corrupt cache进入LLVM/LLD；
- 自有container需要显式materialization步骤，换来跨平台tool差异不进入archive ABI；
- v0不压缩，archive体积大致为metadata与objects之和；压缩/ThinLTO/member index只有在版本升级和Book 14数据支持后引入；
- LinkPlan与tool execution分离，使S5可验证determinism/init而不提前实现S6 cache或S9 CLI。

## Acceptance condition

S5必须提供archive writer→reader→writer、member输入反序、重复构建byte exact；unknown version、truncation、size/count/string、manifest/
content/member digest、duplicate/missing/path、metadata package/target/runtime/dependency/ABI mismatch全部拒绝；失败publication保留旧目标且无
temporary泄漏。

两个library与main必须只消费`.lia`完成materialize/link/run；object与init plan在graph反序后exact，dependency init→dependent init→main
trace与固定Go 1.24.6 fixture一致；metadata source移走后仍能link；corrupt archive不得启动LLD或发布executable。三profile
`book09.slice-05-archive-link`与chapter 06通过后，本ADR才转Accepted。

## Acceptance evidence

2026-08-28，`python3 utils/quality/run_book09.py --jobs 8` 在 Debug、Release、Sanitize 三个 Book 09 build tree 各通过
15/15 active CTest；三份 `archive-link.json` byte exact，SHA-256 均为
`dee14daba67a433914f16d26ef822043e97bd81aa94c7dbfa2d80698596220dc`。证据同时覆盖 36 个 archive/link
mutation 全拒绝、accepted corruption 0、两个 `.lia` 加 root object 的 archive-only link、dependency→dependent→main init trace、
Go 1.24.6 differential、两次 executable byte exact，以及失败链接保留旧目标且 temporary leak 为 0。

实现中进一步固定：build-system package object 不产生平台 `main` wrapper；direct-file compatibility mode仍保留旧wrapper。平台入口只由
LinkUnit选择的versioned startup provider拥有，避免root object与startup harness形成双入口。该边界不改变本ADR的Book 10 runtime
deferred范围。
