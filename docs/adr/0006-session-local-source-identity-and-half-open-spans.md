<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0006：Session-local 源码身份与半开字节 Span

> 状态：Accepted  
> 日期：2026-08-22  
> 决策范围：source ownership、FileID、source location、span、line mapping、source provenance

## Context

Lions 后续 lexer、AST、HIR、MIR、诊断和 debug info 都必须引用同一批源码字节。若各阶段保存
文件名、指针或已经格式化的 `line:column`，文件重名、容器扩容、UTF-8、EOF、生成源码和
import/include 来源都会造成悬空引用或无法还原的诊断。

Clang 使用小型 `FileID`/`SourceLocation` 并由 `SourceManager` 拥有 buffer；Go 的
`token.FileSet` 给同名文件分配不同位置区间，compiler scanner 以 byte width 推进列；rustc
区分 session-global `BytePos`、file-relative offset 和 `StableSourceFileId`，并明确不把
session 的 `start_pos` 写入 metadata。这些实现共同说明“编译期位置”和“跨构建稳定文件身份”
是两个问题。

## Decision

1. 每个 `CompilationSession` 独占一个不可复制、不可移动的 `SourceManager`；不得用
   process-global source table。
2. `SourceManager` 拥有不可变 `SourceBuffer` 到 session 结束。buffer 以稳定地址间接存储，
   因而已返回的只读 `string_view` 不会因登记更多文件而悬空。
3. `FileID` 是 manager-local、从 1 单调分配的 32-bit 源码实例 ID；0 无效。同名甚至同路径
   的两次登记可以得到不同 ID，不按路径静默合并。
4. `SourceLocation` 固定为 `{FileID, uint32 byte_offset}`。offset 允许落在
   `[0, file_size]`，其中 `file_size` 表示 EOF；超出 EOF 必须结构化失败。
5. `SourceSpan` 是同一 source buffer 内的半开字节区间 `[begin, end)`；空 span 合法，
   reversed 和 cross-file span 非法。构造函数不公开，必须由对应 `SourceManager` 校验。
6. 物理 line 和 byte column 在查询时由 byte offset 与 line-start table 推导，均为 1-based。
   只有 LF 推进 Go source line；CRLF 中 CR 从返回的 line text 移除。UTF-8 显示列、tab 展开和
   grapheme width 属于 DiagnosticEngine，不修改稳定 byte span。
7. `SourceBufferKind` 只回答字节来自 physical file 还是 virtual memory；
   `SourceOriginKind` 单独回答实例为何进入 compilation。`Import`、`Include`、`Generated`
   必须引用 manager 中已经存在的 trigger location，因此来源图按构造顺序天然无环。
8. 物理文件使用 binary read，并在完整读取后成为 immutable snapshot；错误、文件数和文件
   大小限制使用 `SourceErrorCode` fail closed。单文件最多 `UINT32_MAX - 1` bytes，保证 EOF
   offset 和最坏情况下的 1-based line count 都可表示。
9. AST/HIR/MIR 只复制 `SourceSpan`，不缓存 line/column 或源码指针。跨文件关系使用一个
   primary span 加相关 span 集合，不制造 cross-file span。synthetic node 继承触发它的最近
   用户 span；确实无源码对应物时才使用 invalid span。
10. `FileID`、`SourceLocation` 和 `SourceSpan` 只在所属 session 生命周期内稳定，禁止直接写入
    incremental cache、object 或跨进程协议。跨构建身份必须另行版本化设计 stable file key、
    path remapping 和 content digest。

## Consequences

正面结果：

- lexer 到 MIR 可以传递小型值而不持有文件系统对象或 buffer lifetime。
- EOF、空文件、UTF-8 和 CRLF 的物理位置可由统一入口复验。
- virtual input 与 physical input 走同一位置模型，测试不需要伪造裸指针。
- import/include backtrace 有可遍历的 source-instance chain，且不把 Go import 当成文本展开。
- 后续可增加内容缓存而不改变 `FileID + byte offset` 公共表示。

必须承担的成本：

- 同一路径重复加载当前会重复保存字节；内容去重必须保持 source-instance provenance。
- line-start table 当前 eager 构建，内存/速度收益要用真实 corpus 测量后才能改为 lazy 或压缩。
- manager-local ID 不能作为持久 artifact key；增量编译必须建立第二层稳定身份。
- 当前只保存 physical position；Go `//line` 的 presumed position 需要 lexer 识别 directive 后建立
  独立映射，不能覆写原始 byte span。

## Rejected Alternatives

- 只保存文件名与 line/column：无法稳定切片，UTF-8/tab 显示策略变化会污染 IR。
- 保存 `const char *`：buffer relocation/lifetime 不可验证，无法表达 EOF 和来源链。
- 把所有文件拼成一个 32-bit global offset：引入总源码空间上限和跨文件排序语义，当前没有
  macro expansion/incremental metadata 需求来抵偿复杂度。
- 按路径唯一化 `FileID`：会丢失同一内容经不同 import/include chain 进入的实例身份。
- 让 span 跨文件：切片、包含关系和 lowering 规则变得不再局部；相关位置应显式组成集合。
- 直接把 `FileID` 持久化：编译输入顺序一变就会指向另一文件。
- 在 SourceManager 中计算 Unicode display column：把诊断渲染策略混入稳定源码坐标。

## Evidence

- [`../books/01-engineering-foundations/06-source-manager-and-stable-locations.md`](../books/01-engineering-foundations/06-source-manager-and-stable-locations.md)：本地源码推导、接口契约与复现实验。
- [`../../include/lions/Basic/SourceLocation.h`](../../include/lions/Basic/SourceLocation.h) 与
  [`../../include/lions/Basic/SourceManager.h`](../../include/lions/Basic/SourceManager.h)：稳定值类型、
  ownership、origin 和查询接口。
- [`../../tests/Basic/SourceManagerTest.cpp`](../../tests/Basic/SourceManagerTest.cpp)：同名实例、EOF、
  UTF-8 byte column、CRLF、span、stable view、origin chain 与资源限制。
- [`../../tests/Frontend/FrontendTest.cpp`](../../tests/Frontend/FrontendTest.cpp) 与
  [`../../tests/Driver/cli_test.py`](../../tests/Driver/cli_test.py)：Session ownership、physical load、
  structured failure 和 CLI artifact boundary。

## Supersession Conditions

改变 span 的半开/同文件语义、把 source ownership 移出 session、让 `FileID` 代表路径而非源码
实例、允许 raw location 持久化，或把 physical/display coordinates 合并，必须新增 superseding
ADR。增加 thread-safe read、content cache、overlay VFS、path remapping、`//line` mapping 或
stable file key 不必推翻本 ADR，但必须保持现有 byte-span 语义并补充并发、缓存和迁移证据。
