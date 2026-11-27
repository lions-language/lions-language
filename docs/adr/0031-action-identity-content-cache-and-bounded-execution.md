<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0031：Action Identity、Content Cache 与 Bounded Execution

> 状态：Accepted  
> 日期：2026-08-28  
> 决策范围：Book 9 ActionID/content ID、local cache、in/cross-process dedup、parallel ActionGraph execution  
> 前置决策：ADR-0005、ADR-0030  
> 后置决策：Book 9 ModuleGraph/manifest、network fetch；Book 14 distributed/performance policy

## Context

S5 已把一个package artifact收敛为带content digest的`.lia`，但build仍会重复执行相同compile/archive/link，且现有`QueryContext`只是
session-local immutable memoization seam，不能被暗中扩大为持久build cache。缓存若遗漏一个语义输入会返回错误成功产物；这比cache miss
严重，因此S6必须先冻结ActionID输入，再实现store与parallel executor。

Go 1.24.6 `cmd/go/internal/cache`明确分离ActionID（完整repeatable computation）与OutputID（输出内容），Action包含dependency、pending、
root failure和ready priority；local disk cache允许重复计算但用lock/commit协议避免corruption。Go hash以toolchain version加盐，并提供verify
mode反查输入。rustc incremental file header则用format/compiler version fail closed，work product与dep graph identity分离；它也说明旧版本
cache miss是正常结果，读入不兼容bytes不是。

Lions不复制Go cache文件名、mtime trim或rustc query serialization。它需要一个与`.lia` identity、PackageGraph和后续ModuleGraph一致的
versioned协议，并把corrupt hit显式留在trace中。

## Decision

### 1. `ActionID v0`

ActionID是以下canonical byte stream的SHA-256，带`LION-ACTION-ID\0`与schema/action-kind domain：compiler fingerprint、package identity、
target/runtime/profile、source/embed/manifest content digest、dependency export/archive ABI digest、tool logical identity+content/version digest、
ordered semantic option，以及固定白名单environment。

unordered table先按name排序且duplicate name拒绝；source/embed/manifest name必须是slash-relative canonical path。tool name、option key与environment
key是stable token。v0 environment只接受`CGO_ENABLED`、`GOAMD64`、`GOARM64`、`LIONS_RUNTIME_MODE`、`SOURCE_DATE_EPOCH`；credential、proxy、
checkout root和ambient `PATH`不得进入或泄漏到canonical dump。

mtime、inode、uid/gid、host absolute checkout path、unordered iteration、worker count和cache root不是语义输入。需要改变debug provenance时应先
规范化为module/package-relative option，而不是hash absolute path。ContentID是artifact raw bytes的SHA-256，与ADR-0030 member integrity digest
共用定义；ActionID和ContentID永不互换。

### 2. Local content-addressed cache v0

layout分离`index/<ActionID>.entry`、`objects/<ContentID>.data`、`locks/`与`quarantine/`。entry包含magic/schema/action/content/artifact-kind/
size并要求canonical exact。get同时校验entry、size与content SHA-256；corruption返回显式`Corrupt`，writable mode先在lock内quarantine再按miss
重建，readonly mode不修改cache且允许uncached compute。

put先计算ContentID并发布content，最后发布ActionID index；两者都使用同目录unique temporary、full write、flush、fsync、atomic rename。
per-action lease覆盖“recheck hit→compute→publish”，进程内keyed mutex与跨进程file lock共同保证同一Action只执行一次；不同Action仍可并行。
失败、取消与partial output永不写success index。content存在时必须重算digest再复用，不能只看size。

v0只承诺single-host local filesystem；不允许network filesystem或distributed lock。quarantine eviction只删除cache自己`v0/quarantine`下的
validated文件，不递归接收caller path。

### 3. Bounded ActionGraph executor

executor消费validated DAG和1..64 worker bound。ready queue按ActionID稳定排序；completion可以并行，但result/diagnostic按graph canonical
topological order合并。diamond dependency只执行一个共享node。dependency failure把同一个root-cause identity传播到dependent incomplete state；
failure不缓存。cancel在新action开始前生效，running producer可读取token并返回cancelled；所有node最终都有terminal state。

cache hit、executed、executed-uncached、recovered-corruption、failed、incomplete、cancelled是不同trace state。worker count、completion timing与
temporary path不得进入normalized report。

## Rejected alternatives

- **只hash command line**：遗漏source/dependency/tool content，必然产生false hit。
- **把mtime加入ActionID**：相同内容touch后无意义失效，checkout复制也不能复现。
- **以ActionID命名大object**：不同action相同输出重复存储，混淆input identity与content integrity。
- **cache miss时先写index**：reader可能观察到尚未完整发布的content。
- **corruption静默当普通miss且不留trace**：无法审计cache硬件/并发故障，可能掩盖持续破坏。
- **一个global mutex**：虽安全但使无依赖package无法并行；采用keyed in-process lease加file lock。
- **复用Frontend QueryContext做disk cache**：泄漏session-local ID并破坏component责任。

## Consequences

- S7/S8只需把canonical manifest/module/fetch digest投影到ActionID命名table，不改变cache格式；
- cache reader比只看mtime/size更贵，但false hit预算固定为0；warm hit不再打开dependency source；
- local cache允许orphan content object，index-last保证它不会成为false hit，后续eviction可安全回收；
- executor不承诺特定wall-clock completion order，只承诺normalized result/diagnostic order。

## Acceptance condition

S6必须覆盖逐字段mutation与反序exact、touch/checkout-root不失效、clean/warm/single/parallel 10次artifact/diagnostic exact、package reverse
dependency invalidation closure、warm hit dependency source open为0；cache故障覆盖half-write、killed producer、truncation、digest mismatch、
concurrent writer、readonly、publication failure与size limit。accepted corruption、false hit、unexpected invalidation、temporary leak均为0。

bounded executor必须证明diamond dedup、worker上限、stable merge、root failure propagation和cancel terminal state。Debug/Release/Sanitize
`book09.slice-06-cache-parallel`、chapter 07与chapter 08通过且三份report byte exact后，本ADR才转Accepted。

## Acceptance evidence

2026-08-28，S6实现`ActionIdentity`、`LocalArtifactCache`与`ActionExecutor`。13个语义字段mutation全部改变ActionID，9个invalid input
fail closed；truncated index、content digest mismatch、readonly miss、size limit、content/index publication failure与显式false-hit mutation均按
本决策处理。8个同进程waiter与2个跨进程waiter各只执行1次producer；持lease producer以exit 86终止后未发布index，下一进程成功重建。

四node diamond在single/parallel clean与10轮warm间normalized artifact/diagnostic exact；warm dependency source read为0，只改变left option时
只重建left/link两个reverse dependent。1个root failure稳定传播到2个Incomplete；running cancel产生2个terminal Cancelled。cache false hit、
accepted corruption、unexpected invalidation、partial index与temporary leak均为0。

`python3 utils/quality/run_book09.py --jobs 8`在Debug、Release、Sanitize各通过18/18 active CTest；三份
`cache-incremental.json` byte exact，SHA-256均为`4ac09a45eb423523bb72a84d582468fcf528004d49da1662a14014f866dea105`，Sanitize无
ASan/UBSan错误。runner按development策略返回2，因为S7—S10仍有17项planned test未激活；这不影响本ADR的S6 acceptance。
