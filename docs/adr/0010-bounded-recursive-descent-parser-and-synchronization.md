<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0010：有界 recursive descent Parser 与显式同步恢复

- Status: Accepted
- Date: 2026-08-22
- Owners: Parse / AST / Frontend
- Scope: Book 1 minimal parser；Book 2 完整 Go 1.24 grammar 必须保持这里的 ownership、progress 与 resource contract
- Related: ADR-0005、ADR-0006、ADR-0007、ADR-0008、ADR-0009

## Context

第 08 章已经生成 complete、source-backed、完成 Go semicolon normalization 的 `TokenBuffer`；第
09 章已经建立 caller-owned `ASTContext`、immutable node、single-parent tree 和 `Error*` node。
本章需要第一次把真实 token 变成 AST，同时避免把临时 Book 1 grammar 变成无法扩展或无法处理
恶意输入的 parser 架构。

本地固定源码给出三条共同证据：

- Go `cmd/compile/internal/syntax/parser.go` 的 `got/want/advance` 使用单调 cursor，并以
  follow-list、statement stop-set 与 EOF 同步；没有 follow-list 时至少消费一枚非 EOF token。
- 同文件 `binaryExpr` 按 precedence 递归，`stmtList` 在 semicolon、right brace 和 statement
  start 附近恢复。
- Clang `Parser::SkipUntil` 明确保证在未命中目标且不是 EOF 时跳过 token，并在 recovery 中处理
  delimiter 与 semicolon boundary。
- rustc `Parser::bump` 记录 token-stream 前进次数，`expect_one_of` 检测同一 unexpected token
  重复失败；expression parser 以最低 precedence 驱动 associative-expression parsing。

Lions 不复制三者的 grammar 或 recovery heuristic，但需要固定相同的工程性质：cursor 单调前进、
同步点有限、递归受限、source error 仍产生可检查树、compiler invariant 失败不能伪装成 source
error。

## Decision

1. `Lions::Parse` 从 `reserved-interface` 升级为 `compiled-static`，公开入口是
   `Parser::parse(TokenBuffer, SourceManager, DiagnosticEngine, ASTContext, ParserOptions)`。
   Parse 只直接依赖 `Basic`、`Lex`、`AST`，不得调用 `Sema`。
2. `TokenBuffer`、`SourceManager` 与 `ASTContext` 都由调用者拥有。`ParseOutput::root` 借用
   `ASTContext`；token buffer 可在 parse 返回后销毁，但 source/context 必须覆盖所有 AST consumer。
3. Parser 只接受 complete、无 lexical error、以唯一末尾 EOF 结束、span 有序且属于同一
   `FileID` 的 token buffer，并要求传入 empty `ASTContext`。违反 API contract 返回 typed
   `ParseFailure` 和 `L3005 parse-invalid-input`。
4. Book 1 使用 hand-written recursive descent。binary expression 使用固定 precedence-climbing，
   同 precedence 保持 left associativity；unary、parentheses、call 与 block 共享显式
   `max_nesting`，默认及当前 reviewed hard cap 为 256，caller 只能收紧。
5. lexer 插入的 semicolon 与 source-written semicolon 对 parser 具有相同 grammar kind；parser
   不重扫 trivia、不重新推断 newline。statement 在 `}` 前可省略 semicolon，其余缺失产生
   `L3001 parse-expected-token`。
6. recoverable source error 返回成功的 `ParseOutput`，以 `syntax_error_count` 标记，并使用
   `ErrorDecl/ErrorStmt/ErrorExpr` 或零宽 recovery child 保持 required edge。缺失 package name
   使用 valid empty span，`File::hasPackageName()` 为 false；source-written name 仍必须 non-empty。
7. top-level 同步点是 `func`、semicolon、EOF；parameter 同步点是 comma、`)`、`{`、EOF；
   statement 同步点是 semicolon、`}`、EOF 与已支持 statement start；argument 同步点是 comma、
   `)`、semicolon、`}`、EOF。同步 routine 不消费需要交还调用者的 structural token。
8. 每个 parse loop 都满足二选一：cursor 前进，或停在调用者明确拥有的 synchronizer。每层还有
   defensive progress check；DiagnosticEngine 达到 error limit 后，parser 不再建恢复 subtree，
   而是单调 drain 到 EOF。
9. AST factory 的 `NodeLimitExceeded`、host allocation failure 和 container length overflow 返回
   `ParseFailure::ResourceLimit` 与 `L3004 parse-resource-limit`。其他 AST factory failure 是
   compiler construction invariant failure，返回 `ASTConstructionFailure` 与 `L3005`，不降级成
   普通 syntax error。失败不返回 partial root，但 context 可能已有 arena node，caller 必须销毁
   context，Parser 拒绝复用 non-empty context。
10. `ParseOutput` dump 由 Parse 提供 `printParseOutput`，再委托 AST dump；Frontend 只经 Parse
    seam 实现 `--dump=ast`。有 syntax error 时仍先输出恢复树，再返回
    `FrontendErrorCode::ParseFailure`；不继续发 `L9001`，也不生成 placeholder artifact。
11. 为保留 source grouping，AST 增加 `ParenExpr`；这是 concrete Book 1 node set 的兼容扩充，
    不改变 ADR-0009 的 arena、identity、immutability 或 single-parent contract。

## Consequences

正面结果：

- vertical source 已形成真实 `SourceManager -> Lexer -> Parser -> AST dump` 链，不再依赖 hand-built
  AST 或 driver 特判。
- syntax error 可以一次报告多项并保留后续函数；diagnostic budget、nesting limit、node budget
  都有独立、可测试的停止语义。
- precedence/grouping 由 AST shape 直接证明，Sema 不需要从 token 重新猜 expression 结构。
- 完整 Go parser 可以扩充 token/node/production，而无需改变 source ownership、parser result、
  context lifetime 或 Frontend failure routing。

必须承担的成本：

- Book 1 recovery tree 是语法恢复结果，不保证所有 node 可进入 Sema；第 11 章必须把 `Error*` 与
  empty recovery span 当作显式 poison。
- 当前只支持单返回值、单 target/value、identifier type 和有限 statement；合法但尚未进入 Book 1
  token/grammar 的 Go source 仍由当前阶段诚实拒绝。
- hand-written recovery set 会随完整 grammar 扩大；新增 production 必须同时补 first/follow、
  progress、nesting、diagnostic-budget 与 malformed corpus evidence。
- AST dump 是 debug/golden 格式，不是 stable serialization protocol。

## Rejected Alternatives

- 用 parser generator 完成本章：不会自动解决 source ownership、semicolon normalization、AST
  factory invariant、error budget 或恶意嵌套；Book 1 的小 grammar 用 recursive descent 更容易把
  production 与恢复边界放在同一处审查。
- 遇到第一个 syntax error 立即失败：无法证明恢复树、后续 declaration preservation 和 error-limit
  policy，也不适合作为完整 Go tooling frontend 的基础。
- 任意 token 都跳到下一个 semicolon：会跨过 `}`、后续 `func` 和合法 statement start，造成级联
  丢失；同步必须按 grammar context 区分。
- parser 重新检查 trivia/newline 并插入 semicolon：与 ADR-0008 冲突，会产生两套 normalization。
- Parser 自己长期拥有全局 AST/context：破坏 per-session lifetime，使 query、并行编译与测试相互
  污染。
- 用 null 表示所有缺失 child：consumer 无法区分 optional grammar 与 required-but-broken grammar；
  `Error*`/empty span 才能保持结构语义。
- 不设 nesting limit，只依赖 OS stack：对恶意 unary/parenthesis/block input 没有受控 failure，
  sanitizer 与 production host 的失败点也不一致。

## Evidence

- [`../books/01-engineering-foundations/10-minimal-parser-and-recovery-boundaries.md`](../books/01-engineering-foundations/10-minimal-parser-and-recovery-boundaries.md)：
  固定源码推导、grammar、实现主路径与复现实验。
- [`../../include/lions/Parse/Parser.h`](../../include/lions/Parse/Parser.h)、
  [`../../lib/Parse/Parser.cpp`](../../lib/Parse/Parser.cpp)：public lifetime contract、cursor、
  precedence、synchronization、resource failure 与 dump seam。
- [`../../tests/Parse/ParserTest.cpp`](../../tests/Parse/ParserTest.cpp)：valid AST、precedence、
  recovery、256-case deterministic malformed stress、nesting/error/node budget 与 invalid API input。
- [`../../lib/Frontend/FrontendAction.cpp`](../../lib/Frontend/FrontendAction.cpp)、
  [`../../tests/Driver/cli_test.py`](../../tests/Driver/cli_test.py)：真实 pipeline、`--dump=ast`、
  parse failure routing 和 no-placeholder artifact。

## Supersession Conditions

完整 Go token/node/production、lossless syntax tree、selective backtracking、generic ambiguity handling、
parser event stream、parallel file parsing、diagnostic quality heuristic 或版本化 serialized syntax 可以
扩展本 ADR，但必须保持 caller/session ownership、单调 progress、EOF completion、source/compiler
failure 区分和资源上限。

取消 parser nesting/resource limit、让 source error 直接触发 process abort、把 semicolon
normalization 移回 parser、允许 recovery 绕过 DiagnosticEngine、返回悬空 AST pointer、让 Parse
依赖 Sema/Frontend/Driver，或在 syntax failure 后继续 codegen，必须新增 superseding ADR。
