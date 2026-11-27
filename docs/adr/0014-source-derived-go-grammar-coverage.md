<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0014：从固定 Go 源码派生语法覆盖矩阵

## 状态

Accepted，2026-08-22。

## 背景

“支持完整 Go 语法”如果只写在路线图中，无法回答缺了哪条 production、由哪个 parser 入口负责、需要
哪类 negative/recovery test，也无法阻止 Go baseline 或测试集合静默漂移。直接手工抄写一份 EBNF
同样不可靠：它会与固定 `doc/go_spec.html` 形成第二个权威来源。

本地 Go 1.24.6 的 `cmd/compile/internal/syntax/parser.go` 明确说明，源码中的 production annotation 只是
guideline：一条 grammar rule 可能由多个 parse method 完成，一个 method 也可能覆盖多条 rule。
`parser.arrayOrTArgs` 还会在看到更多 token 后才区分 array type 与 type arguments；因此 coverage matrix
不能被误当成 parser generator 输入或“一条 production 对一个 C++ 函数”的硬编码关系。

Clang 的 `Parser::SkipUntil` 会平衡 delimiter 并依据上下文选择恢复边界；rustc 的 `Parser` 使用
`Restrictions` 改变相同 expression parser 在 statement、ambiguous literal 等上下文中的行为。这些实现
共同说明：公开 grammar 定义接受范围，但 production ownership、上下文状态和恢复策略必须另行审计。

## 决定

1. `config/syntax/go1.24.6-grammar-coverage.json` 是第 2 卷语法覆盖的 tracked authority。它固定
   Go version/revision、`doc/go_spec.html` digest、EBNF count/digest、规范性词法 section、Book 2
   compatibility requirement、owner chapter、Lions component/entry point、syntax representation 与
   positive/negative/recovery corpus ID。
2. `utils/syntax/check_go_grammar.py` 直接从固定 Go 1.24.6 的 `<pre class="ebnf">` block 提取
   production。manifest 中 166 条 production 必须与源码顺序完全一致，不能缺失、重复、增加或换序。
3. EBNF 之外的 `Comments`、`Tokens`、`Semicolons`、keyword/operator 等规范性词法 section 单独锁定；
   invalid UTF-8 forward progress、lossless trivia、line/build/compiler directive 等 Lions compatibility
   requirement 单独列出，不能假装它们已经被 EBNF 覆盖。
4. coverage group 是审计和 ownership 单位，不是 parser call graph。一个 group 可以映射多个 entry point，
   同一个 entry point 也可以服务多个 group；实际歧义和恢复状态由对应章节说明并测试。
5. 状态严格按 `planned -> partial -> implemented -> verified` 推进。只有 `verified` 才算 Book 2 Exit Gate
   coverage；改为 `verified` 前，positive、negative、recovery corpus path 必须真实存在并进入 CTest。
6. parser 只决定 syntax structure。conversion/call、index/type arguments 等需要类型信息的最终分类由第
   3 卷 Sema 完成，coverage matrix 不授权 parser 提前做完整 type checking。

## 后果

- Go baseline 或规范文件改变会在 digest/revision gate 失败，必须通过显式 baseline migration 处理。
- 章节完成度可以按 production、规范性词法 section 和 compatibility requirement 审计，不再依赖正文
  中“已支持”的自然语言声明。
- manifest 中的 planned C++ symbol 是 ownership 计划；实现迁移时必须同步更新 manifest 和 corpus，不能
  保留指向不存在入口的 verified 记录。
- 该机制只证明语法范围有归属以及已声明证据存在，不证明静态语义、runtime、stdlib 或任意 Go project
  已经可编译；这些仍由第 3—13 卷关闭。

## 验证

`book02.grammar-coverage` 检查固定 Go source identity、spec digest、166 条 EBNF production、14 个规范性
词法 section、7 个 compatibility requirement 和 27 个 ownership group。对应 self-test 会注入缺失/
重复 production、错误 digest、缺失词法 section、跨章节 corpus ID 与未知 compatibility requirement，
确认 validator 全部 fail closed。

Book 1 CTest preset 只选择 `^book01\.`，Book 2 preset 只选择 `^book02\.`；因此第 2 卷新增测试不会改变
第 1 卷冻结的 exact 18-test gate。该命名空间过滤属于 quality corpus 隔离，不允许用来隐藏同卷测试。
