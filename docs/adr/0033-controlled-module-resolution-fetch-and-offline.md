<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0033：受控 Module Resolution、Fetch 与 Offline 边界

> 状态：Accepted  
> 日期：2026-08-28  
> 决策范围：MVS、replace/exclude/retract、proxy/direct/checksum、module content store、private、vendor/offline  
> 前置决策：ADR-0031、ADR-0032  
> 后置决策：S9 CLI workflow 与 manifest mutation UX

## Context

ADR-0032 已把 `lion.mod`、`go.mod`、`go.sum` 与 `go.work` 规范化为唯一的 immutable
`CanonicalModuleGraph`，但该图只表达 roots 和 constraints，并不声称已经选出 build list。若 resolver 自行读取环境、网络或主机
module cache，ActionID 将漏掉输入，private module 还可能被错误发送到 public proxy/checksum service。

Go 1.24.6 把 `modload.Requirements/ModuleGraph`、`mvs.Graph`、`modfetch.TryProxies`、`dirhash.Hash1`、module zip
validation 与 vendor consistency 分层。Lions 保留这些可观察不变量，但不复制 Go 的全局状态、cache layout 或 VCS 私有实现。

## Decision

### 1. Resolver 只消费 canonical graph 与显式 provider

`ModuleResolver` 接收 `CanonicalModuleGraph`、versioned options 和一个 `ModuleRequirementProvider`。provider 以
`ModuleVersion` 为键返回带 provenance 的 go version 与 requirements；resolver 本身不打开文件、不读取环境、不访问网络。

选择遵守 minimal version selection：同一路径取最高 canonical semantic version，main/workspace root 的空版本优先于外部版本；exact
replace 优先于 wildcard replace；local replacement 永不触发 fetch。exclude 命中立即稳定失败。retract 只记录 provenance 和 warning，已经
显式要求的版本仍可构建，与 Go 对已固定 retracted version 的行为一致。

unpruned 模式遍历全部 reachable requirement；pruned/workspace 模式始终纳入 root requirements，只继续展开 Go 1.17 之前的 module。
这对应 Go lazy module loading 的 graph boundary；按 package import 触发的 lazy expansion 仍由后续 package planner 请求 provider，不能让
parser 猜测包归属。

### 2. Policy、transport、validation 与 publication 分离

`ModuleNetworkPolicy` 只接收显式 environment table，白名单固定为 `GOPROXY`、`GONOPROXY`、`GOPRIVATE`、`GOSUMDB`、
`GONOSUMDB`。proxy 的 `,` 只在 not-found/gone 时 fallback，`|` 可在 transport error 后 fallback；`off` 与 offline mode 都禁止
transport。private/no-proxy pattern 在构造 request plan 前应用，private path 不得先发送给 public endpoint。

transport 是 injected typed request/response 接口：proxy 与 direct/VCS 都接收 argv-like fields，不接收 shell command。trace 只保存
redacted endpoint、status、content digest 和 attempt ordinal；URL userinfo、token、authorization 和未白名单环境不得进入 trace、cache key
或 diagnostic。

下载的 zip 在 publication 前验证 module@version prefix、central/local record bounds、compression、CRC、path clean、case collision、
symlink、file count、compressed/uncompressed size 和 root `go.mod` 规则。checksum 使用 Go `h1:` directory hash；zip metadata、mtime 与压缩
选择不影响 hash。验证后 raw content 以 SHA-256 进入 `ModuleContentStore`，采用同目录 temporary file、fsync 与 atomic rename；offline hit
只按已验证 content ID 读取，offline miss 不访问 transport。

### 3. Vendor 是可验证的替代输入，不是网络 fallback

`vendor/modules.txt` 解析为 versioned canonical records。Go 1.14+ graph 要求每个 direct requirement 标记 explicit，version 与
replacement 必须与 canonical graph 一致；unknown metadata、duplicate/case collision、缺失 explicit、额外 explicit module、replacement
mismatch 和 tamper 全部拒绝。vendor mode 成功后不允许 proxy/direct fallback；workspace/local replacement 仍保持最高优先级。

## Rejected alternatives

- **resolver 直接读取 `GOPROXY`/home module cache**：输入不可重放，secret 与 host path 会污染 persistent identity。
- **把 HTTP/VCS 做成 shell string**：quote、credential 与 signal/cancellation 边界不可审计。
- **checksum mismatch 后尝试下一 proxy**：会把 integrity failure 降级成 availability failure。
- **只检查 zip entry 字符串、不验证 central/local bounds 与 CRC**：截断、overlap 或伪造 size 可绕过 content policy。
- **vendor 缺项时静默访问网络**：offline/reproducibility 语义被破坏。

## Consequences

- S9 command 层可以选择 readonly/vendor/offline policy，但不能改变 resolver 算法或临时扩大网络权限；
- HTTP、checksum database与VCS client可替换，测试使用loopback fixture，library不依赖ambient network；
- content store 与 action cache 都是 content addressed，但 schema、entry type 和 corruption domain 分开；
- Go module zip/h1 可直接做 differential，Lions 不读取官方 Go compiled archive/export data。

## Acceptance condition

S8 必须以固定 Go 1.24.6 oracle 证明 MVS selected list、replace 和 pruning 分类；loopback proxy 覆盖 404/410/transport fallback、checksum
mismatch、zip-slip/symlink/case collision/oversize/truncation；private path public request、credential leak、nonfixture connection、accepted
corruption 均为 0。vendor/offline hit/miss/tamper 和 atomic publication 必须有正负测试。Debug/Release/Sanitize 的 slice 08、chapter 11/12
报告 byte exact 后才能把本 ADR 转为 Accepted。

## Acceptance evidence

2026-08-28，S8 在独立 `ModuleResolver` 中关闭 unpruned/pruned/workspace selection、main precedence、exact/wildcard/local replace、exclude 与
retract provenance；固定 Go 1.24.6 unpruned selected list 为 8 modules，差异 0。legacy module requirement 被展开，Go 1.17+ transitive metadata
在 pruned graph 延迟，MVS v1.1/v1.3 选择 v1.3。

loopback proxy 共 13 次受控连接，覆盖 404、410、comma/pipe、cold/warm、checksum mismatch、zip-slip、case collision、symlink、truncation 与
size limit。Go `h1:` exact；resolver/archive-store/vendor rejection 分别为 3/11/5。private proxy request、nonfixture connection、credential leak、
offline connection、accepted corruption 与 temporary leak 均为 0；direct request 只使用 typed `git` argv。

Debug/Release/Sanitize 各通过 24/24 active CTest，三份 module-resolution report byte exact，SHA-256 均为
`83672d8f9a71e285ef039576c27c611308d7537f3ba7c0b9a28637eb702c5e53`。development runner 按设计返回 2，因为 S9—S10 仍有
11 项 planned test 未激活。
