# ADR-0001：Go 源码兼容与二进制边界

> 状态：Accepted  
> 日期：2026-08-20  
> 决策范围：language、compiler、runtime、module、stdlib、toolchain、release

## Context

“语法兼容 Go”不足以描述项目目标。一个 parser 可以接受全部 grammar，却无法构建依赖 stdlib、cgo、Go assembly、directive 和 module workspace 的真实项目。反过来，如果为了兼容而读取 Go export data、链接 Go runtime 或依赖 Go private ABI，Lions 就失去独立 runtime 和优化空间。

必须同时固定 source compatibility 的量词和 binary interoperability 的边界。

## Decision

1. Baseline 固定为 Go 1.24.6、commit `7f36edc26d4e`，production v1 primary target 为 Linux x86-64 ELF。
2. 在相同且可获得的 external native dependency 下，官方 `go build`/`go test` 能从源码处理的 project，Lions 必须以 `lion build`/`lion test` 不修改 source 完成对应工作，并满足 Go specification 和项目测试要求的 observable behavior。
3. Source surface 包括 `.go`、完整适用 stdlib、可构建 `cmd/internal` package、`go.mod/go.sum/go.work`、vendor、cgo、Go Plan 9 assembly、known directive、generated source、target-compatible `.syso` 和 manifest 中 build mode。
4. `lion.mod` 是推荐 manifest。不存在时直接读取 Go manifest；同时存在时 `lion.mod` 是 Lions build authority，冲突必须 diagnostic，不修改 Go file。所有输入归一化为一个 `ModuleGraph`。
5. cgo、Go assembly 和 directive 可以 compile/build time translation 到 Lions native MIR/runtime/ABI。Compatibility identity 不得引入 interpreter、长期 adapter、额外 dynamic dispatch 或可消除 wrapper。
6. 拒绝官方 Go compiler object/archive、export data、build cache、runtime ABI 和 plugin binary。Target-compatible `.syso` 是 external native object，不属于 Go compiler ABI。
7. Go 未规定的 map iteration、scheduler order、address、diagnostic wording 或 private layout 不要求逐次一致；差分必须分类，不能用 unspecified 掩盖规范规定行为。

## Consequences

正面结果：

- 现有 Go project 的 source investment 可以保留。
- Lions 可以独立设计 ABI、GC、scheduler、archive 和优化。
- cgo/asm/directive 的兼容成本可以在 compile time 消除。
- 兼容成功与 binary rejection 都能进入 machine-readable test。

必须承担的成本：

- v1 需要完整 stdlib、cgo、assembly、directive、module 和 real-project corpus，不是只完成 language frontend。
- Go baseline/version/target 升级必须重做 inventory 和 compatibility impact。
- Go internal source contract 会反向压力测试第 5—8 卷 ABI/runtime。

## Rejected Alternatives

- 只承诺 grammar/核心语言：无法满足任意 Go source project。
- 只实现常用 stdlib 子集：compatibility scope 无法闭合。
- 依赖官方 Go runtime/export data：与独立 runtime 和超越 Go 的优化目标冲突。
- 同时承诺 Go binary ABI：会把首个 production release 锁定在未版本化 private ABI 上。

## Evidence

- [`../design/source-compatibility-scope-review.md`](../design/source-compatibility-scope-review.md)：固定源码 inventory。
- [`../compatibility/go1.24-manifest.yaml`](../compatibility/go1.24-manifest.yaml)：machine-readable scope。
- Go directive：`go-compiler-research/workspace/go/src/cmd/compile/internal/noder/lex.go`、`noder.go`。
- cgo：`go-compiler-research/workspace/go/src/cmd/cgo/`。
- assembly/link：`go-compiler-research/workspace/go/src/cmd/asm/`、`src/cmd/link/`。

## Supersession Conditions

改变 Go baseline、primary target、source compatibility 量词、module precedence，或者加入 Go binary ABI，必须新增 superseding ADR，并附完整 compatibility/performance impact、migration plan 和重跑矩阵。

