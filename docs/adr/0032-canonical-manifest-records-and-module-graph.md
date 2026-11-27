<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0032：Canonical Manifest Records 与唯一 ModuleGraph

> 状态：Accepted  
> 日期：2026-08-28  
> 决策范围：`lion.mod`、`go.mod`、`go.sum`、`go.work` parsing/provenance、coexistence、canonical ModuleGraph input  
> 前置决策：ADR-0001、ADR-0031  
> 后置决策：ADR-0033 controlled fetch/checksum；S9 manifest mutation UX

## Context

S0已冻结persistent module/package identity，S6已冻结ActionID与cache，但还没有manifest产生module constraint graph。若分别为`lion.mod`和
Go manifest建立resolver，replace/workspace/MVS/cache会出现两套语义，最终无法说明一个package究竟由哪份输入选中。

Go 1.24.6 `x/mod/modfile`先把`go.mod`与`go.work`解析成带syntax position的不同record，`cmd/go/internal/modload`再决定root、workspace
replace与graph pruning。Cargo也把manifest provenance与resolved package graph分层。Lions沿用这个架构不变量，但不复制Go私有AST或让parser
直接访问network/cache。

## Decision

### 1. 四种输入、一个record model

`ManifestParser`是pure byte parser，显式接收format与repository-relative logical name。它支持Lions module、Go module、Go workspace和Go
checksum四种format，保留每个record的logical file/line/column。known directive按format白名单；unknown/future directive、unknown block、
unterminated quote/block、invalid arity与resource limit全部fail closed。

Go module读取`module/go/toolchain/require/replace/exclude/retract/godebug/tool`；workspace读取`go/toolchain/use/replace/godebug`；checksum读取
`module version h1:digest`。`lion.mod`使用`module/language/go/toolchain/require/replace/exclude/retract/use`，其中language是Lions source
baseline。comments不进入semantic record，`// indirect`只投影require flag；raw manifest ContentID仍进入ActionID，因此注释变化可按caller策略
选择是否使parse action失效。

### 2. Canonical constraint graph

所有record经验证、排序、exact duplicate collapse后进入唯一`CanonicalModuleGraph`：authority、roots、requires、replaces、excludes、retracts、
workspace uses与checksums。graph是S8 MVS/fetch的输入，不提前声称已选定完整build list。

module path、semantic version、Go/toolchain version和local path在canonicalization前验证。persistent graph不接受absolute host replacement/use path、
backslash、NUL或case-fold collision；caller必须先把workspace路径规范化为logical relative path。相同key的conflicting duplicate拒绝，不能依赖
unordered iteration或“最后一条碰巧获胜”。

### 3. coexistence与优先级

存在`lion.mod`时它是authority；同目录`go.mod`仍被解析验证，但module path或显式Go baseline冲突返回稳定`AuthorityConflict`，不能静默混合。
不存在`lion.mod`时，`go.work`定义workspace roots与workspace replace优先级；无`go.work`时恰有一个`go.mod` root。parse/build/list是只读
操作，不写任何manifest；S9 mutation command必须先产生versioned plan/diff再atomic commit。

`go.sum`只提供已知checksum record，不参与版本选择。S8 fetch必须在content publication前消费它；缺失checksum在offline/local replace等情形的
政策由ADR-0033决定，parser不得猜测。

## Rejected alternatives

- **每种manifest各带resolver**：会产生多套replace/MVS/cache identity。
- **发现`lion.mod`后不解析`go.mod`**：隐藏冲突和future directive，迁移结果不可审计。
- **允许ambient absolute path进入graph**：checkout复制后identity变化并泄漏host目录。
- **按文件最后一项解决conflicting duplicate**：顺序成为隐式policy，mutation工具难以给出安全diff。
- **parser读取module cache/network**：语法错误、选择错误与I/O错误无法分层，也绕过ADR-0033权限边界。

## Consequences

- S8 resolver只消费一个canonical graph，不关心源manifest格式；
- Go-only模式可直接与固定Go 1.24.6 oracle比较root/replace/require；
- Lions对host absolute local replacement比Go CLI更严格，未来若需支持必须引入workspace-root-to-logical-path projection，不得直接hash绝对路径；
- future Go directive需要显式schema升级或分类，旧reader不会静默接受。

## Acceptance condition

S7必须覆盖四format round-trip canonical dump、block/comment/quoted token、unknown directive/version/path/duplicate/conflict/resource mutation；
`lion.mod` authority conflict与Go workspace root/replace优先级必须稳定。固定single-module与workspace fixture的roots/require/replace结果应与
Go 1.24.6 `go list -m -json all`的适用投影零差异，parse/build/list后manifest bytes不变。

Debug/Release/Sanitize的`book09.slice-07-module-manifest`、chapter 09和chapter 10全部通过，三份report byte exact后，本ADR转Accepted。

## Acceptance evidence

2026-08-28，S7实现四format `ManifestParser`与`CanonicalModuleGraph`。27个schema/resource/syntax/directive/path/version/duplicate/checksum
mutation与5个authority/root/forged-model graph mutation全部拒绝；caller提供的parsed model在graph boundary重新canonicalize验证。semantic record
反序exact而raw manifest ContentID保持不同，parse/list后locked fixture byte不变。

single module与two-root workspace分别对照固定Go 1.24.6 `go list -m -json all`，main roots、local replacement与适用module projection
unclassified difference为0；`lion.mod`与兼容`go.mod/go.sum`共存时Lions authority稳定，冲突接受数为0，canonical graph中host absolute path为0。

三profile各通过21/21 active CTest，三份`module-manifest.json` byte exact，SHA-256均为
`85c1cd22f85690773b0617bedd2c521388b5d26ab61e15d11ac6db26db98acaf`。runner按development策略返回2，因为S8—S10仍有14项
planned test未激活。
