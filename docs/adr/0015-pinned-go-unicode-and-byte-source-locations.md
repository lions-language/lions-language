<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0015：固定 Go Unicode 分类与 byte-based 源码位置

## 状态

Accepted，2026-08-22。

## 背景

Lions 要接受固定 Go 1.24.6 的合法源码。identifier 规则不是“UTF-8 解码成功即可”，也不是 C++、Rust
常用的 Unicode XID 规则：Go specification 把 `unicode_letter` 定义为 Unicode category `Letter`，把
`unicode_digit` 定义为 category `Nd`，下划线由 `letter` 规则额外加入。

固定 Go 源码中的 `cmd/compile/internal/syntax/source.go::source.nextch` 以 UTF-8 rune 为扫描单位，但其
column 按 rune 的 UTF-8 byte width 增长。非法编码由 `utf8.DecodeRune` 变成 width 为 1 的 `RuneError`，
诊断后继续；初始 U+FEFF BOM 被跳过，中间 BOM 被诊断后跳过。随后
`scanner.go::scanner.atIdentChar` 使用 `unicode.IsLetter`、`unicode.IsDigit` 与 `_` 判断 identifier，
并把非 ASCII 的非法 identifier character 保留在 recovery name 中以减少后续 parser 级联。

不能直接复用 Clang 或 rustc 的 identifier table。固定 Clang 的 `Lexer::tryConsumeIdentifierUTF8Char`
查询 `XIDStartRanges`/`XIDContinueRanges`；固定 rustc 的 `rustc_lexer` 调用 `unicode_ident::is_xid_start`
和 `is_xid_continue`，并显式核对依赖间 Unicode version。XID 与 Go 的 `Letter/Nd` 接受集合不同。
同样不能调用依赖 host locale 的 `iswalpha`：构建机器 locale 变化会改变语言接受范围。

第 1 卷 ADR-0006 已将物理位置稳定为 session-local `FileID + byte offset` 和半开 span；本章需要明确
Unicode、BOM、CRLF 和诊断 display width 是否改变该决定。

## 决定

1. Lions 的 Go 1.24.6 compatibility baseline 固定 Unicode 15.0.0 的 `Letter` 与 `Nd` 行为。版本依据是
   固定 Go tree 的 `src/unicode/tables.go::Version`，不动态跟随 host C++ library、LLVM 或操作系统。
2. `utils/syntax/go-unicode-scan/main.go` 在固定 Go toolchain 下穷举 U+0080—U+10FFFF，查询
   `unicode.IsLetter`/`unicode.IsDigit`；`generate_unicode_tables.py` 将连续 code point 压缩为 checked-in
   C++ range table。普通 Lions build 和运行不依赖 Go toolchain。
3. generator 必须验证 Go revision、version file 与 clean tree；scratch、Go build cache 和临时文件全部
   位于仓库的 `out/tmp/syntax/unicode-tables/`。生成结果保存 Unicode version、range/count、scanner digest、
   canonical table digest 和 output digest，`--check` 不一致即失败。
4. Lex 内部 UTF-8 decoder 严格拒绝 unexpected continuation、invalid leading byte、truncation、invalid
   continuation、overlong encoding、surrogate 和超出 U+10FFFF 的值。对任何非空 malformed input，
   result width 固定为 1；只有 EOF 返回 width 0。所有 caller 必须按该 width 前进。
5. 初始 UTF-8 BOM 保留为 `ByteOrderMark` trivia；其他位置的 BOM 产生稳定
   `lex-misplaced-bom` 诊断和 source-backed `Invalid` token。这个恢复 token 与 Go scanner 跳过 BOM 的
   内部表示不同，是 Lions 为 lossless tree、formatter 和 IDE 保留错误字节所有权的有意差异。
6. 合法 Go identifier 接受 ASCII letter、`_`、Unicode `Letter` 开头，以及上述集合加 ASCII/Unicode
   `Nd` 的 continuation。非 ASCII `Nd` 出现在首位，或合法 UTF-8 code point 不属于 `Letter/Nd` 时，
   产生 `lex-invalid-identifier-character`；它仍保留在一个 recovery `Identifier` 中，避免 token
   fragmentation。源码 spelling 不做 Unicode normalization。
7. `SourceLocation`/`SourceSpan` 永远使用原始 byte offset，`SourcePosition` 的 physical line 和
   `byte_column` 从 1 开始；只有 U+000A 改变 line。CRLF 中 CR 是前一行的物理 byte，line text/rendering
   可隐藏终止 CR。tab、East Asian width、combining mark 的 display column 仅由 diagnostic renderer
   计算，不能写回稳定源码位置。
8. 新增三个不复用的稳定词法诊断身份：2004 `lex-invalid-utf8`、2005 `lex-misplaced-bom`、2006
   `lex-invalid-identifier-character`。NUL 和其他 ASCII invalid character 继续使用 2001
   `lex-invalid-character`。

## 后果

- 同一份源码在不同 locale、不同 libc 和不同 LLVM Unicode table 下得到相同 token boundary。
- C++ table lookup 对 ASCII 保留常量时间 fast path；非 ASCII 使用排序、互不相交的 range array 做
  binary search。它避免把完整 million-entry table 放进 binary，也避免编译时链接 Go runtime。
- 升级 Go baseline 时，即使 grammar 没变，也必须比较 Go Unicode version、重新生成表、审查新增/删除
  code point，并重跑 identifier、diagnostic、differential 和性能 corpus；不能只改版本字符串。
- byte column 适合稳定序列化、slice 和 source reconstruction，但人类看到的 caret column 可能不同；
  renderer 必须从 line bytes 独立计算 display width。
- Lions 在 malformed source 上不承诺与 Go scanner 的内部 token 对象逐字节相同；承诺合法源码接受集合、
  确定性诊断、有限前进和 lossless source ownership。最终差分允许的恢复表示差异由第 17 章分类。
- 生成 range table 记录 Go BSD-3-Clause notice；分发时必须携带 `LICENSES/BSD-3-Clause.txt`。

## 验证

`book02.unicode-table-generation` 在固定 Go 1.24.6 上重新查询并核对 136052 个 non-ASCII letter、670 个
non-ASCII digit、657/63 个压缩 range 和双方 digest。`book02.unicode-lexer` 覆盖 ASCII fast path、BMP/
astral letter、Unicode Nd continuation、digit-at-start、combining mark、valid U+FFFD、七类 malformed
UTF-8、初始/中间 BOM、CRLF byte position、分号插入和 source reconstruction。

该 ADR 改动第 1 卷 provisional lexer 的 Unicode 行为，因此合入时除 Book 2 Debug/Release/Sanitize 外，
必须重跑 `utils/quality/run_book01.py` 的三 profile、18-test exact regression gate。
