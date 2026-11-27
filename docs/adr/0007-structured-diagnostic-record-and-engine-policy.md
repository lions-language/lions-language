<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0007：结构化诊断 Record、Engine Policy 与 Consumer 分离

> 状态：Accepted  
> 日期：2026-08-22  
> 决策范围：diagnostic identity、record、builder、consumer、error limit、fix-it、text rendering

## Context

Lions 后续 lexer、parser、type checker、lowering、codegen、runtime contract checker 和 IDE 都会
产生诊断。如果每个阶段直接拼接 stderr，message 改写会破坏测试和工具；多位置关系、fix-it
applicability、错误上限及 JSON/LSP 输出也无法从纯文本可靠还原。

第 06 章已经固定 session-local `FileID + byte offset + half-open SourceSpan`，但刻意没有把
Unicode display width、颜色或终端布局塞进源码坐标。诊断层必须消费这些 span，又不能改变其
语义。

固定本地源码提供了共同边界：Clang 分离 `DiagnosticBuilder`、`DiagnosticsEngine` 与
`DiagnosticConsumer`，并由 engine 执行 error limit；rustc 的 `DiagInner` 分别保存 code、
`MultiSpan`、children 和 suggestions，emitter 消费结构化 record，suggestion 带
`Applicability` 且 multipart edit 不得重叠；Go compiler 默认最多报告 10 个错误，`-e` 解除
限制。LLVM Support 提供版本固定、locale-independent 的 UTF-8 terminal column width。

## Decision

1. 每条诊断以 `DiagnosticDefinition {DiagnosticID, default severity, stable code}` 标识；message
   不属于 identity。ID 0 无效，文本显示使用 `L` 加至少四位十进制数。
2. 所有内建 definition 进入一个 constexpr catalog；numeric ID 与 stable code 在编译期均须
   唯一。每个 engine 构造时预登记 catalog，运行时 definition 的 ID/code/severity 冲突转成
   fatal identity-conflict 并停止 session。
3. producer 构造结构化 `Diagnostic`：identity、severity、message、至多一个 primary label、
   任意 secondary label、可选位置 note，以及带 replacement/applicability 的 fix-it。不得把
   ANSI、formatted line/column 或已排版 snippet 存入 AST/HIR/MIR/Diagnostic record。
4. `DiagnosticBuilder` move-only；active builder 析构时自动发出一次，显式 emit 后不得重复。
   builder 拒绝 invalid label span、第二个 primary 和同一诊断内的重叠 fix-it。
5. 每个 `CompilationSession` 拥有一个 `DiagnosticEngine`；engine 引用该 session 的
   `SourceManager` 与一个生命周期覆盖 session 的 consumer。engine 负责 definition validation、
   severity counters、error limit、fatal/stopped state 和 suppression；consumer 不反向决定编译
   控制流。
6. 默认 error limit 为 10，0 表示 unlimited。达到上限后的下一条普通 error 被 suppress，并
   只发一次 fatal `too-many-errors`；随后停止 emission。warning 不消耗 error budget，fatal
   计入 error count 并立即停止。
7. `DiagnosticConsumer` 接收完整 record 与只读 SourceManager。当前提供 recording consumer 和
   text consumer；未来 JSON/SARIF/LSP 必须新增 consumer，不得要求 producer 重新拼装数据。
8. fix-it applicability 固定为 MachineApplicable、MaybeIncorrect、HasPlaceholders、Unspecified。
   当前 renderer 只显示，不自动修改文件；自动应用必须另行增加 source-version 与原子写入
   contract。
9. text renderer 从 byte span 临时计算 terminal column：tab width 可配置；printable UTF-8
   使用固定 LLVM 23 `columnWidthUTF8`；combining/CJK width 遵循该版本实现；invalid UTF-8 与
   non-printable byte 转成 `\xNN`。SourcePosition 的 physical byte column 保持不变。
10. text renderer 默认最多显示 6 条 span source line，单行最多渲染 16 KiB；超限时保留行号、
    byte column 和 label，但省略原行。所有用户控制 message、filename、label、source control
    byte 与 replacement 必须 sanitize；ANSI 只能由 renderer 生成。
11. color mode 是 typed Auto/Always/Never。Auto 是否启用由 Driver composition root 明确传入
    stderr terminal capability，不由 lower component 查询 process-global terminal state。
12. FrontendResult 负责 C++ action 控制流，Diagnostic 负责用户/工具可见报告。Frontend 已发出
    error 时 Driver 只传播失败 exit code，不重复打印 message。session 创建前的 command-line
    parse error 当前保持独立的 Driver stderr contract。

## Consequences

正面结果：

- message 可以改进而不改变 ID/code，结构测试无需解析最终文本。
- 同一 producer record 可供 terminal、recording 和未来 machine-readable consumer 使用。
- primary/related location、note 和 fix-it 关系在 lowering 过程中不会丢失。
- error flood、hostile terminal byte、超长行和 captured-output color drift 有统一防线。
- lexer/parser 只依赖 `Lions::Basic` 接口，不需要依赖 Driver 或 stderr。
- fixed LLVM SDK 同时固定 Unicode width 数据，Debug/Release 不依赖 host locale。

必须承担的成本：

- `Lions::Basic` 为 Unicode width 私有链接 LLVM Support；bootstrap SDK 与 license gate 必须继续
  覆盖这项依赖。
- `Diagnostic` 当前拥有 message/vector，单条诊断会分配内存；若 profiling 证明是瓶颈，优化
  必须保持 consumer contract，不得退回直接打印。
- engine 与 text consumer 当前 single-thread consumed；同 session 并发需要定义 deterministic
  ordering、同步和 merge。
- text width 是 generic terminal approximation，不保证所有字体、emoji grapheme cluster 或
  ambiguous-width terminal 的视觉结果一致。
- session-local span 不能直接进入持久 JSON/cache；presumed location、stable file identity 和
  path remapping 仍需独立版本化。

## Rejected Alternatives

- producer 直接写 stderr：无法测试结构、统一限流或支持 IDE，错误很容易重复打印。
- 以 message 字符串作为 ID：文案改进和本地化都会成为破坏性协议变更。
- 只保留 numeric ID：机器协议难读且手工分配冲突不易审计；stable code 必须同样唯一。
- 允许多个 primary span：失去“主错误位置”的确定排序；其他关键位置应明确标为 secondary/note。
- 把 fix-it 编码进 help message：工具无法判断 edit range、replacement、重叠与 applicability。
- consumer 自行执行 error limit：不同输出格式可能得到不同编译控制流，attached note 可能孤立。
- 使用 libc `wcwidth`：结果依赖 locale 和 host Unicode data，不满足固定 toolchain 的可复现性。
- 原样输出 source/message：允许 terminal escape injection 与多行诊断伪造。
- 对任意长度源码行完整构造 display map：接近上限的单行会造成数倍内存放大。
- Auto color 直接在 Basic 调用 `isatty`：lower component 获得 process-global policy，unit test 难以
  确定复现。

## Evidence

- [`../books/01-engineering-foundations/07-structured-diagnostics-and-rendering.md`](../books/01-engineering-foundations/07-structured-diagnostics-and-rendering.md)：
  本地源码推导、调用链、边界和复现实验。
- [`../../include/lions/Basic/Diagnostic.h`](../../include/lions/Basic/Diagnostic.h)、
  [`../../lib/Basic/Diagnostic.cpp`](../../lib/Basic/Diagnostic.cpp)：identity catalog、record、builder、
  engine policy 与 counters。
- [`../../include/lions/Basic/TextDiagnostic.h`](../../include/lions/Basic/TextDiagnostic.h)、
  [`../../lib/Basic/TextDiagnostic.cpp`](../../lib/Basic/TextDiagnostic.cpp)：固定 Unicode width、tab、
  multiline/long-line bound、sanitization 与颜色。
- [`../../tests/Basic/DiagnosticTest.cpp`](../../tests/Basic/DiagnosticTest.cpp)：identity conflict、RAII、
  error limit、fix-it、UTF-8/CJK/tab、多行、hostile bytes 与资源边界。
- [`../../tests/Frontend/FrontendTest.cpp`](../../tests/Frontend/FrontendTest.cpp)、
  [`../../tests/Driver/DriverTest.cpp`](../../tests/Driver/DriverTest.cpp) 和
  [`../../tests/Driver/cli_test.py`](../../tests/Driver/cli_test.py)：session ownership、typed options、
  stable ID、color capability、no duplicate output、exit/artifact contract。

## Supersession Conditions

将 message 变成 identity、允许 consumer 改变 compilation policy、让多个 primary 失去确定主次、
取消 fix-it applicability、改变默认 error limit/0-unlimited 语义、把 terminal display coordinate
写回 SourceSpan，或允许用户输入生成未过滤 ANSI，必须新增 superseding ADR。

增加 warning group、localization、JSON/SARIF/LSP consumer、presumed location、generated
diagnostic catalog、并发 buffer/merge、自动 fix-it applicator 或更完整 grapheme renderer 不必推翻
本 ADR，但必须保持结构化 record 和 identity，并补相应 schema、determinism、安全与迁移证据。
