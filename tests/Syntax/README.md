<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Book 2 syntax corpus

本目录承载第 2 卷完整 Go 1.24.6 语法前端的本地 fixture；外部固定 Go corpus 由 runner 按 revision 发现：

- `Inputs/full.go`：跨 production 的合法、directive 与 roundtrip fixture；
- `CompleteSyntaxTest.cpp`：合法/非法/恢复/无损定点断言；
- `UnicodeLexerTest.cpp`：第 01 章 byte/Unicode 边界；
- `SyntaxFuzzSmokeTest.cpp`：固定 seed mutation 与 nesting limit；
- `utils/syntax/run_differential.py`：固定 Go 生产源码和 syntax testdata 差分。

`config/syntax/go1.24.6-grammar-coverage.json` 中的 corpus ID 是全局唯一 logical ID；
`config/syntax/book-02-corpus-evidence.json` 按 owner chapter 把每个 ID 的 positive/negative/recovery
分类绑定到上述实际 CTest。validator 要求所有 evidence test 都属于 Book 2 required exact set；不以建立
空目录作为 verified 证据。

fixture、seed、expected policy 和差分 runner 属于源码输入，应提交。运行日志、fuzz 临时输入与聚合报告分别写入
被忽略的 `out/` 和 `artifacts/quality/book-02/`，不得写入系统 `/tmp`。
