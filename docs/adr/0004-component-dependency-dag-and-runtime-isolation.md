# ADR-0004：Compiler Component DAG 与 Runtime 隔离

> 状态：Accepted  
> 日期：2026-08-21  
> 决策范围：repository layout、CMake targets、compiler layering、runtime boundary、tests/tools roots

## Context

目录命名不能阻止底层组件 include/link 上层组件。Lions 后续会同时扩展完整 Go frontend、
HIR/MIR、LLVM backend 和独立 runtime；若 Parse/Sema、Driver/Frontend 或
compiler/runtime 形成环，第一卷基础设施将无法被工具、测试和后续 runtime 单独复用。

Clang、rustc 与 Go compiler 都提供了真实模块边界证据，但它们的语言需求和历史耦合
不同，不能直接复制某一份依赖图。

## Decision

1. `config/architecture/component-graph.json` 是内部 C++ component identity、layer、目录和
   允许直接依赖的唯一 machine-readable authority；边 `A -> B` 表示 A 消费 B。
2. 固定 `Basic`、`Runtime`、`Lex`、`AST`、`Parse`、`Sema`、`HIR`、`MIR`、
   `CodeGen`、`Frontend`、`Driver` target identity。未实现组件使用明确的
   `reserved-interface`，不得用空 archive 冒充实现。
3. 所有内部依赖必须同时在 allowlist 中并严格指向更低 layer。CMake 配置期检查该约束，
   独立 checker 复核 manifest、目录、literal include 与负例。
4. `Parse` 不依赖 `Sema`；Parse 产出可恢复 AST，Sema 独立消费 AST 并产出 semantic
   result，HIR lowering 再消费二者。
5. `Frontend` 是编译阶段 composition root；`Driver` 只依赖 Basic 与 Frontend，不直接
   拥有所有 lower stage。
6. `Runtime` 不依赖 compiler component，compiler component 也不能依赖 Runtime。
   compiler/runtime 通过版本化 operation/ABI schema 对接，最终 program 在 link boundary
   接入 runtime implementation。
7. `tools/` 与 `tests/` 是 consumer root；production component 不得反向依赖 executable
   glue、fixture、mock 或 golden data。

## Consequences

正面结果：

- 错误依赖在 configure phase 失败，不等待 link 或 code review。
- parser、semantic analysis、IR consumer、tool 和 runtime 可以在明确边界下单独测试。
- 稳定 `Lions::<Component>` alias 允许组件从预留 INTERFACE 演进成真实 STATIC target，
  而 consumer 名称不变。
- Runtime 实现不会被编译器进程误链接，也不会为了 compiler utility 形成反向耦合。

必须承担的成本：

- 新增合法 edge 也必须同时修改 authority、解释责任并重跑 architecture gate。
- coarse-grained component 变大后可能需要拆分，但拆分必须迁移 target consumer。
- side table、lowering API 和 compiler/runtime schema 需要显式设计，不能靠跨层指针省事。

## Rejected Alternatives

- 只靠目录和 code review：不能产生确定性失败证据。
- 完全复制 Clang `Parse -> Sema`：不符合 Lions 分卷验证完整 syntax/recovery 的目标。
- 让 Driver 直接依赖所有阶段：会把 command planning 与 compilation execution 混合。
- 让 CodeGen 链接 Runtime：混淆 emitted runtime contract 与 compiler process dependency。
- 为未来组件创建空 `.cpp`/archive：制造虚假的 implemented 状态和无意义 artifact。

## Evidence

- [`../books/01-engineering-foundations/04-repository-layout-and-dependency-direction.md`](../books/01-engineering-foundations/04-repository-layout-and-dependency-direction.md)：源码对照、完整图与复现实验。
- [`../../config/architecture/component-graph.json`](../../config/architecture/component-graph.json)：机器可读 authority。
- [`../../cmake/LionsComponents.cmake`](../../cmake/LionsComponents.cmake)：配置期 enforcement。
- [`forbidden-basic-to-driver.cmake`](../../tests/Architecture/forbidden-basic-to-driver.cmake) 与 [`forbidden-direct-link/CMakeLists.txt`](../../tests/Architecture/forbidden-direct-link/CMakeLists.txt)：helper 与直接链接的反向边负例。

## Supersession Conditions

新增违反现有 layer 方向的 edge、让 Runtime 与 compiler component 相互依赖、取消
Parse/Sema 或 Driver/Frontend 分离、改变既有 target identity，必须新增 superseding ADR。
新 ADR 要给出替代 graph、compatibility/performance impact、producer/consumer migration、
受影响 corpus 和从第 04 章开始需要重跑的 gate。

## Book 4 落地注记（2026-08-26）

Book 2—3 已将 production frontend 从 provisional `ast::File + SemanticModel` 迁移为
`SyntaxTree + PackageSemanticArtifact`。因此 `HIR -> Parse` 现在是 manifest 中的显式 direct edge，
`lib/HIR/CMakeLists.txt` 同步声明 `Parse` public dependency；方向仍为 layer 40 -> layer 20，
不改变本 ADR 的 DAG、Parse/Sema 分离、Runtime 隔离或 target identity。旧 `HIR -> AST` edge 仅保留
Book 1 vertical-slice regression，production `hir::typed::Lowering` 消费完整 syntax/semantic artifact。
