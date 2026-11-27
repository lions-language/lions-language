<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0016：完整 Go syntax 使用独立 lossless tree

## 状态

Accepted，2026-08-22。

## 背景

第 1 卷的 arena AST 只覆盖 object-emission vertical slice。它没有完整 Go 1.24 node family、trivia、
directive 和错误节点；若直接扩写并让 formatter/IDE依赖它，semantic transformation 会污染源码视图，
错误文件也无法得到稳定结构。同时，第 1 卷已经冻结 emit-object regression，不能在 Book 2 开始时删除。

## 决定

1. `SyntaxParser::parse` 是完整 Go 1.24 syntax entry point，消费完整且无词法错误的 `TokenBuffer`，输出
   `SyntaxParseOutput` 与 source-backed `SyntaxTree`。
2. `SyntaxNode` 只存 kind、parent、token range 和 error bit；physical byte 由 token/trivia 唯一拥有。
3. `reconstructSource` 必须证明所有 source bytes 无 gap/overlap 恰好归属一次，并执行
   reconstruct–lex–parse round trip。
4. call/conversion、index/type argument 等依赖 binding 的分类在 syntax tree 中保持未决；第 3 卷投影为
   typed AST/semantic side table，不反向改写 syntax tree。
5. 第 1 卷 `Parser` 暂时只服务旧 emit-object pipeline；完整 grammar 只在 `SyntaxParser` 演进。后续将旧
   pipeline 改为 syntax-to-AST projection 时，必须保持 Book 1 regression。

## 后果

- formatter、IDE 和 compiler 可共享同一 source ownership，而不共享 semantic mutation。
- Book 2 同期存在两个 parser entry，但不存在两份完整 Go grammar；旧 entry 的范围明确冻结。
- tree node 很小且可移动，代价是 consumer 通过 token range 取 spelling，不能持有临时字符串指针。
- 第 3 卷负责建立完整 typed AST view；它不能通过重新解析源码改变 Book 2 acceptance。

## 验证

`book02.complete-syntax` 检查完整 fixture、Error node、每 byte 唯一 ownership 和 round trip；
`book02.go-parse-differential` 检查完整 syntax acceptance；每 profile 的 18 个 Book 1 test 验证旧 pipeline
未退化。
