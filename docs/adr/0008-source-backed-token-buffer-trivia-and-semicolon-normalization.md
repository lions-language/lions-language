<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0008：Source-backed TokenBuffer、Lossless Trivia 与分号规范化

> 状态：Accepted  
> 日期：2026-08-22  
> 决策范围：token identity/layout、spelling ownership、trivia attachment、semicolon insertion、lexical recovery

## Context

Lions 的 production v1 必须接受完整 Go 1.24.6 源码，但第 1 卷只需要整数、布尔表达式、
函数、局部变量、调用和 `return` 的 vertical slice。若第 1 卷为了省事把 token 写成
`{kind, std::string spelling}`、丢弃注释，或让 parser 根据行号猜自动分号，第 2 卷实现完整
Go lexer、lossless syntax tree、directive 和 formatter 时就必须推倒公共基础设施。

第 06 章已经固定 session-local `FileID + byte offset + half-open SourceSpan`，第 07 章已经固定
结构化诊断与 engine-owned error limit。因此 lexer 应当消费相同 source snapshot 和 diagnostic
engine，而不是另建字符串、位置或错误通道。

固定本地源码给出三类约束：Go compiler 的 `syntax.scanner` 用 `nlsemi` 在 lexer 中把换行、含
换行的块注释和 EOF 规范化为 `_Semi`；其 `source.nextch` 在注释和字面量内部也检查 NUL、UTF-8
和 BOM。Clang `Token` 保存 location、length、kind、flags，拼写仍引用 source buffer；
Clang tooling 的 `TokenBuffer` 明确区分 source-spelled token 与变换后的 token stream。rustc 的
`rustc_lexer::Token` 只保存 kind 和 byte length，whitespace/comment 也作为可观察 raw token，
并保证未知输入仍消费 bytes。

## Decision

1. `Lions::Lex` 从 `reserved-interface` 原子升级为 `compiled-static`，公开依赖仅为
   `Lions::Basic`。Frontend 为执行当前 vertical slice 增加对 Lex 的 private direct dependency；
   Lex 不依赖 AST、Parse、Frontend、Driver 或 LLVM。
2. 每个 `Token` 保存 `TokenKind`、一个 session-local `SourceSpan`、leading `TriviaRange` 与
   flags，不拥有 spelling string、identifier interning 或 literal value。拼写通过
   `TokenBuffer::spelling(SourceManager, index)` 临时切片。
3. `TokenBuffer` move-only，属于一个 `FileID`，分别拥有 dense token vector 与全局有序 trivia
   vector。它总以 `EndOfFile` sentinel 结束，并记录 `lexicalErrorCount` 与 `isComplete`；当前
   token/trivia record 分别由 static assertion 限制在 32/24 bytes 以内。
4. whitespace、newline、line comment、block comment 和文件开头 UTF-8 BOM 都保留为 trivia。
   每段物理 trivia 恰好属于下一枚物理 token 的 leading range；文件尾 trivia 属于 EOF。
   插入 token 不拥有 trivia。忽略插入 token后，依次拼接每枚物理 token 的 leading trivia 与
   spelling，必须 byte-identical 重建 source snapshot。
5. Go 自动分号在 lexer 中规范化。当前 subset 中 identifier、decimal integer、`)`、`}` 和
   `return` 使状态变为 eligible；随后第一个 LF、含 LF 的块注释或真实 EOF 产生一个
   `Semicolon`。插入分号具有零宽 span 与 `Inserted` flag；源码中的 `;` 具有一字节 span 且
   flag 为空。换行已插入后，EOF 不得重复插入。
6. `Lexer::lex` 的结构失败与源码错误分离：无效 `FileID` 返回 `LexResult::failure`；可恢复词法
   错误发出结构化诊断，同时在 buffer 中保留覆盖坏 bytes 的 `Invalid` token 或带 malformed
   flag 的 trivia。每条恢复路径必须消费至少一个 byte，禁止错误输入导致死循环。
7. `DiagnosticEngine` 继续独占 error-limit policy。若 engine 停止且尚有未扫描 bytes，lexer
   在停止 offset 放置 parser-safe EOF sentinel，并把 buffer 标为 incomplete；不得把恢复前缀
   冒充完整 tokenization。
8. 编码检查覆盖整个物理 source，包括 comment 和当前尚不支持的 literal。文件开头 BOM 作为
   trivia 保留；中间 BOM、NUL 和 malformed UTF-8 使用 `L2001 lex-invalid-character`。合法
   UTF-8 comment 必须接受。第 1 卷未实现的合法 Go token 使用
   `L2003 lex-unsupported-token`，unterminated block comment 使用
   `L2002 lex-unterminated-block-comment`；不得静默误分类为 identifier。
9. Book 1 `TokenKind` 只包含 vertical slice 所需的四个 keyword、decimal integer、必要 delimiter
   和 operator。该 enum 不是持久 cache、object ABI 或外部 protocol；第 2 卷可以扩充/reorder
   kind，但必须保持 source-backed token、lossless trivia、inserted flag、EOF/completeness 和
   recovery contract。
10. `--dump=tokens` 使用注入给 `EmitObjectAction` 的输出 stream，输出 kind、byte span、trivia
    range、inserted/completeness/error metadata 与 byte-escaped spelling。用户控制的 control、
    invalid UTF-8 和 non-ASCII byte 不得原样进入 dump。
11. 固定 Book 1 host C++ library 缺少 `<span>`，因此 `Basic::ArrayRef` 提供最小只读连续 view；
    它不拥有或延长 vector lifetime。Lex public API 不得因此私有链接或泄漏 LLVM `ArrayRef`。

## Consequences

正面结果：

- parser 只消费已经完成 Go 分号规范化的显著 token，不需要重新扫描 trivia 或行号。
- formatter、directive classifier、lossless tree 与 IDE 可以读取原注释/空白，不必重新打开文件。
- token 数量增长不会造成每枚 identifier/literal 都复制一份 spelling；source snapshot 是唯一
  byte owner。
- unsupported、invalid、unterminated 和 error-limit stop 都有可观察边界，当前阶段不会用
  `L9001` 掩盖 lexer 失败。
- 第 2 卷替换完整 Unicode/keyword/literal/operator 分类时，可以保留 SourceManager、diagnostic、
  token buffer、trivia attachment、dump 与 Frontend orchestration。

必须承担的成本：

- trivia 额外占内存；这是 lossless tooling 的明确成本，后续只能在保持索引/重建语义的前提下
  压缩表示。
- leading trivia 的所有权与 parser token 顺序不是同一件事：一个块注释中的换行可产生插入
  分号，但整段注释仍由下一枚物理 token 持有。consumer 必须通过 range/flag 判断，不能按
  vector 邻接猜 attachment。
- `TokenBuffer` 和其中 span 都是 session-local，不能直接写入跨 session cache。持久格式仍需
  stable file identity、content digest 和 schema version。
- 第 1 卷的 `L2003` 是显式阶段缺口，不是 production v1 的兼容承诺；第 2 卷完整 lexer gate
  关闭对应合法 Go token 后，ID 仍保留但不再用于已支持语法。

## Rejected Alternatives

- 每个 token 拥有 `std::string`：重复 source bytes、增加分配，并让 source edit/provenance 关系
  不清楚。
- 丢弃 whitespace/comment：parser 眼前更简单，但 lossless tree、directive、formatter 和源码
  重写只能重新扫描，两个 lexer 会逐渐产生语义漂移。
- 把 trivia 伪装成 parser token：显著 grammar 必须在每个位置过滤 whitespace/comment；独立
  ordered trivia store 同时保留 bytes 与紧凑 parser stream。
- parser 插入分号：parser 必须理解 comment 内换行和 EOF lexing 状态，错误恢复时容易在不同
  parser entry point 得出不同 token stream。
- 只保存 line/column：不能无损切片，UTF-8/tab display policy 会污染 source identity，也违背
  ADR-0006。
- 首个错误立即失败且不返回 buffer：无法验证恢复、IDE 不可继续、error-limit 失去作用。
- 对合法但未实现的 Go token 随意拆分：会把阶段缺口推迟成难定位的 parser/type error；明确
  `Invalid + L2003` 更诚实。
- 直接采用 Clang `Token`/LLVM `ArrayRef` 作为 public API：会把 C/C++ preprocessor 语义和外部
  ABI 泄漏进 Go-compatible frontend，并破坏 Lex 只依赖 Basic 的组件边界。

## Evidence

- [`../books/01-engineering-foundations/08-minimal-token-and-lexer.md`](../books/01-engineering-foundations/08-minimal-token-and-lexer.md)：
  固定源码推导、主路径、边界与复现实验。
- [`../../include/lions/Lex/Token.h`](../../include/lions/Lex/Token.h)、
  [`../../lib/Lex/Token.cpp`](../../lib/Lex/Token.cpp)：source-backed record、trivia attachment、
  buffer 与安全 dump。
- [`../../include/lions/Lex/Lexer.h`](../../include/lions/Lex/Lexer.h)、
  [`../../lib/Lex/Lexer.cpp`](../../lib/Lex/Lexer.cpp)：扫描、分号规范化、编码检查和恢复。
- [`../../tests/Lex/LexerTest.cpp`](../../tests/Lex/LexerTest.cpp)：byte-identical reconstruction、
  comment newline、EOF、invalid UTF-8/BOM/NUL、unsupported token 与 error-limit incomplete buffer。
- [`../../tests/Frontend/FrontendTest.cpp`](../../tests/Frontend/FrontendTest.cpp)、
  [`../../tests/Driver/cli_test.py`](../../tests/Driver/cli_test.py)：Frontend failure routing、
  `--dump=tokens` 与 no-placeholder artifact。

## Supersession Conditions

让 token 拥有独立 spelling、丢弃 physical trivia、把分号插入移到 parser、取消 inserted/explicit
区分、把 incomplete recovery prefix 标成 complete、允许 lexer 绕过 DiagnosticEngine 限流，或
让 Lex 依赖 AST/Parse/Frontend/Driver，必须新增 superseding ADR。

增加完整 Go keyword/operator/literal/Unicode 分类、directive metadata、identifier interning、
token hash/index、并行 lexing、compressed trivia、stable serialized token schema 或增量 re-lex
不必推翻本 ADR，但必须保持 source ownership、lossless reconstruction、normalization identity、
forward progress 与 session boundary，并补 compatibility、determinism、resource 和性能证据。
