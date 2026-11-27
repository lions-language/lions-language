# Go 1.24.6 源码兼容范围 Review

> 状态：2026-08-20 scope-review evidence  
> 结论：原十卷方案不足以达到“编译任意 Go 源码”；已重排为十四卷；初次 review 建立 schema v2，Book 1 Ch02 已用 token-aware inventory 升级为 schema v3

> 后续迁移：本文保留十卷→十四卷的历史范围论证；2026-08-30 的 ADR-0039 在不缩小 v1 源码兼容量词的前提下，
> 将实现/性能检查细分为二十三卷。当前卷号和 owner 以 ADR-0039 与 `docs/books/README.md` 为准。

## 1. Review 问题

本 review 不把“parser 接受 Go grammar”误写成“能编译 Go project”。它逐项检查固定 Go source tree 中实际存在的 source kind、toolchain metadata 与 runtime boundary，并回答这些工作由哪一卷关闭。

判定目标以 [`language-charter.md`](language-charter.md) 为准：固定 Go 1.24.6、Linux x86-64 和相同 external native dependency，官方 `go build`/`go test` 能从源码处理的 project，Lions 也能不修改 source 完成相应操作。

## 2. 固定源码证据

| Source tree | Version evidence |
| --- | --- |
| `go-compiler-research/workspace/go` | tag `go1.24.6`，commit `7f36edc26d4e` |
| `llvm/llvm-project` | commit `dad32c83e524` |
| `rust-compiler-research/workspace/rust` | commit `3179a47d6771` |

对 `go-compiler-research/workspace/go/src` 的初始 inventory：

| 项目 | 数量 | 含义 |
| --- | ---: | --- |
| `.go` | 7117 | grammar/type/stdlib/tool source 不是小型 corpus |
| `_test.go` | 1601 | source compatibility 必须包含 test variant/tool behavior |
| `.s` | 595 | Go assembly 不能作为 v1 非目标 |
| `go/build` 可识别的 native companion | 179 | C/C++/Objective-C/Fortran/header/preprocessed assembly/SWIG 必须进入 cgo/FFI 范围 |
| raw text 命中 `import "C"` 的 candidate | 287 | 初始 scope seed；包含字符串/模板等 false positive |
| raw text 命中 `go:linkname/noescape/nosplit` 的文件 | 550 | 初始 scope seed；directive 与 ABI/runtime 深度耦合 |

这些数字用于证明 scope 不能缩减，不是最终 machine inventory。Book 1 Ch02 使用固定 Go lexer/parser 排除 raw string/template payload 后，得到 271 个真正 `import "C"` 的 `.go` 文件，并以 [`../compatibility/inventory/go1.24.6-linux-amd64.json`](../compatibility/inventory/go1.24.6-linux-amd64.json) 的 digest 为 authoritative baseline。
| `.syso` | 20 | 必须区分 external native object 与 Go compiler binary artifact |
| Linux/amd64 `go list std` package | 345 | “核心标准库子集”不满足 arbitrary source goal |

这些是 scope seed，不是最终 manifest。第 1 卷必须以 machine-readable script 重跑，记录 include/exclude、file digest、GOOS/GOARCH、CGO/experiment 和 generator version。

### 2.1 可复验命令要点

文件数量使用 `rg --files`，cgo/directive 使用 `rg -l`。stdlib 清单必须显式绑定被研究的 source tree，并关闭当前 workspace module mode：

```bash
go_root="$(realpath ../go-compiler-research/workspace/go)"
env GOROOT="$go_root" \
    GO111MODULE=off \
    "$go_root/bin/go" list std
```

如果不锁定 `GOROOT` 与 module mode，本机安装路径或当前 workspace 会污染清单；本 review 实际捕获过该失败，因此第 1 卷 inventory command 必须把这些环境项写入 manifest，而不能依赖 shell 默认值。

## 3. Directive 源码证据

固定 Go compiler 的主要入口：

- `src/cmd/compile/internal/noder/lex.go`：`nointerface`、`noescape`、`norace`、`nosplit`、`noinline`、`nocheckptr`、`systemstack`、write-barrier、cgo、uintptr 与 register pragma。
- `src/cmd/compile/internal/noder/noder.go`：`linkname`、`embed`、`generate`、`cgo_*`、`wasmimport/wasmexport` 的解析/位置约束。
- `src/cmd/go/internal/load/godebug.go` 与 `src/cmd/go/internal/work/exec.go`：`//go:debug` 属于 build action，不只是 parser comment。
- `src/cmd/cgo/gcc.go`：`#cgo noescape` 与 `#cgo nocallback` 需要被验证为 effect contract。

因此 known directive 不能简单“忽略注释”。Lions 可以使用自己的内部机制，但必须在 compile/build time 映射到 symbol、escape、stack、root、barrier、foreign-call 或 platform contract，并为错误承诺提供 verifier。

## 4. 关键边界决定

### 4.1 Source compatible，binary incompatible

接受 `.go`、Plan 9 `.s`、cgo、directive、Go manifest 和 target-compatible `.syso`；拒绝 Go compiler archive/object/export data/runtime ABI/build cache/plugin binary。`.syso` 是 external native link input，不应被误归为 Go ABI。

### 4.2 `lion.mod` 不妨碍 Go project 兼容

`lion.mod` 推荐；缺失时直接读取 `go.mod/go.sum/go.work`。两者都在时 `lion.mod` 权威、冲突 diagnostic、不修改 Go file。所有输入归一化为一个 `ModuleGraph`，避免两套 resolver 漂移。

### 4.3 编译期替换必须零额外兼容税

cgo、assembly、directive 和 `go:generate` command 都允许编译期/action-plan 转换；compatibility identity 不得进入最终 runtime dispatch。用 identical canonical IR/call path 优先证明；无法证明时使用 compatible/native ratio CI 下界 0.99。

### 4.4 完整 stdlib 和 Go command source 都要进 corpus

第 10 卷关闭 Linux x86-64 public stdlib/API 和其 internal dependency；第 13 卷 Tier-0 还包含固定 Go source distribution 中官方工具能构建的 `cmd/*`/internal package。这避免“第三方项目能编，Go 自己的复杂 source contract 却没覆盖”。

## 5. 为什么必须从十卷扩为十四卷

原第 9 卷同时承担 package/module、stdlib、FFI，原第 10 卷又同时承担 compatibility closure、性能和 release。实际 source inventory 表明这会导致四个问题：

1. cgo 与 GC/scheduler/Clang ABI 没有独立稳定点；
2. 595 个 assembly source 与 550 个关键 directive 使用文件只能被推迟或降级；
3. stdlib/API completion 没有空间做 source-driven coverage；
4. release 卷会一边补 feature 一边挑 performance corpus，破坏 gate 独立性。

十四卷把第 9—14 卷拆成 build graph、完整 stdlib、cgo、assembly/directive/build mode、生态 closure、production/performance release。第 13 卷先冻结已经 correctness-valid 的 workload，第 14 卷才能公平评测。

## 6. 尚未消失的风险

- “任意 Go 代码”仍受固定 version/target/相同 external dependency 限定；升级 Go 或平台要重新 inventory。
- 完整 source compatibility 的工作量远大于 language frontend；第 10—13 卷不能为了进度降低 manifest status。
- Go internal directive 与 ABI 会随版本变化；registry 必须 generated/versioned，而不是散落 hard-code。
- Go assembly 与 copying stack/async preemption 的组合可能反向要求第 5—8 卷 ABI 升级；只能通过 ADR 和全量回归处理。
- +10% real-app throughput 是 draft release objective；必须在第 13 卷预注册 workload/weight，不能根据结果挑选。
- 当前共享主机不能签发 performance gate；必须先登记 exclusive reference runner。

## 7. Review 结论

修改后的路线在规划层面可以达到用户定义的目标，前提是把 manifest 的所有 `v1-required` 项视为 release blocker，严格执行十四卷顺序，并保持 Go binary incompatibility。任何把完整 stdlib、cgo、Go assembly、known directive、Go manifest 或 Tier-1 project 降为 optional 的后续变更，都会让“编译任意 Go 源码”重新变成不成立的宣传语。
