<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0005：不可变 Invocation、单次 Session 与 Non-caching Query 接缝

> 状态：Accepted  
> 日期：2026-08-21  
> 决策范围：driver planning、frontend configuration、compilation lifetime、phase query boundary

## Context

Lions 需要让同一 compiler process 能执行多个彼此隔离的 compilation，并让 Parse、Sema、
HIR、MIR 与 CodeGen 在后续实现时进入统一依赖接缝。若直接让 `main()` 修改 global flags 并
逐阶段调用，测试、embedding、并行 job、失败清理和增量演进都会依赖隐式状态。

当前 AST/HIR/MIR key、artifact identity 和 invalidation protocol 尚不存在，因此也不能以
“生产级”为名提前实现一个没有正确依赖模型的持久 query cache。

## Decision

1. `Driver` 只在 `buildCompilation` 局部范围内修改
   `frontend::CompilerInvocationOptions`。所有结构 validation 由
   `CompilerInvocationFactory` 完成，成功后得到不可 assignment、只暴露 const getter 的
   `frontend::CompilerInvocation`。
2. `CompilerInvocation` 属于 Frontend public boundary；Driver 创建并消费它，但 Frontend
   不得为了读取配置反向依赖 Driver。跨阶段 target scalar 位于 Basic。
3. 一次 driver request 先形成 `Compilation` 与 `FrontendJob`；help/version 是 driver-only
   request，不创建伪 frontend action。一个 package compilation job 可以持有多个源输入。
4. 每个 frontend job 建立独立 `CompilationSession`。Session 按值持有 invocation，并拥有
   自己的 `QueryContext`；不得以 process-global singleton 替代。
5. `FrontendAction` 使用 begin/execute/end 生命周期。begin 成功以后，即使 execute 失败也
   必须调用 end；execute failure 保持 primary result。
6. Query definition 以 typed `Key`、typed `Value`、non-empty stable name 和 deterministic
   key description 标识。Provider 按 query signature 注册；重复 provider、空 provider 和
   同名不同 C++ query type 必须失败。
7. `QueryContext` 维护 active query stack，按 `(query type, key equality)` 检测循环并报告
   完整闭环；不同 key 的同类递归不得误报。
8. 当前 QueryContext 明确 non-caching、session-local、single-thread consumed。它不承诺
   memoization、dependency graph、persistent format、incremental invalidation 或并发调度。
9. CLI 成功、compilation failure、command-line failure 分别使用 exit 0、1、2；未实现
   frontend pipeline 必须失败且不得生成占位 artifact。

## Consequences

正面结果：

- argv mutation 不会泄漏到编译阶段，测试和 embedding 可以构造独立 invocation。
- Driver/Frontend 依赖方向与第 04 章 component DAG 一致。
- 阶段实现可以通过 provider 注册接入，缺失 provider 和循环有结构化失败，而不是空指针或
  C++ stack overflow。
- cache policy 可以在 key、ownership 与 invalidation 稳定后演进，不需要替换所有阶段调用
  入口。
- 当前实现进度可由 plan success 与 compile failure 两条路径准确观察。

必须承担的成本：

- options 与 immutable invocation 是两个类型，新增字段必须同时更新 parser、factory、
  plan printer 和 tests。
- non-caching query 会重复计算；在引入正确 cache protocol 以前不得用隐藏 side map 绕过。
- 一个 Session 当前不能作为跨线程共享 query service；并发模型升级需要显式同步设计和
  stress evidence。
- query stable name 目前不是持久 artifact identity；若写入 cache，需要版本化 schema 与
  collision/migration policy。

## Rejected Alternatives

- process-global flags/session：不同 compilation 会互相污染，无法可靠 embedding 或并行。
- 把 `CompilerInvocation` 定义在 Driver：会迫使 Frontend 反向依赖上层。
- Driver 直接调用 Parse/Sema/CodeGen：把 job planning 与阶段执行重新混合。
- `std::any`/RTTI provider registry：丢失 compile-time signature，并与固定 RTTI OFF LLVM
  环境不协调。
- 只按 query type 检测循环：会误杀相同 query、不同 key 的合法递归。
- 立即缓存所有 query result：当前没有稳定 key identity、dependency/invalidation 或
  artifact version，无法证明缓存正确。
- pipeline 缺失时创建空 `.o`：把未实现能力伪装成成功 artifact。

## Evidence

- [`../books/01-engineering-foundations/05-driver-invocation-session-and-query-context.md`](../books/01-engineering-foundations/05-driver-invocation-session-and-query-context.md)：源码推导、接口说明和复现实验。
- [`../../include/lions/Frontend/CompilerInvocation.h`](../../include/lions/Frontend/CompilerInvocation.h)：factory 与 immutable product。
- [`../../include/lions/Frontend/QueryContext.h`](../../include/lions/Frontend/QueryContext.h)：typed provider 和 cycle detector。
- [`../../tests/Frontend/FrontendTest.cpp`](../../tests/Frontend/FrontendTest.cpp)：non-cache、递归、cycle 与 action lifetime 负例。
- [`../../tests/Driver/DriverTest.cpp`](../../tests/Driver/DriverTest.cpp) 与
  [`../../tests/Driver/cli_test.py`](../../tests/Driver/cli_test.py)：argument/job/exit/artifact boundary。

## Supersession Conditions

取消 immutable invocation、把 session state 改为 process-global、让 Frontend 依赖 Driver、
绕过 provider seam 形成第二套阶段入口，或改变 query cycle identity，必须新增 superseding
ADR。引入缓存和并发 query 不必否定本 ADR，但必须新增 ADR 固定 key/hash、result ownership、
dependency/invalidation、threading、persistent schema、failure recovery 与 migration evidence。
