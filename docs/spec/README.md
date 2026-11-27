# Lions 规范文档索引

> 状态：Book 8 并发 happens-before/atomic 条款与 runtime litmus 已落盘；public v1 仍由第 14 卷冻结  
> 语言基线：Go 1.24.6 / Go Spec 1.24

本目录回答“程序必须表现成什么样”。书籍解释为什么和如何实现；implementation、test 与 compatibility manifest 必须回链到稳定条款 ID。

| 文档 | 内容 | 主要所有卷 | 稳定点 |
| --- | --- | --- | --- |
| [language.md](language.md) | 词法、语法、静态与顺序执行语义 | 第 1—4 卷 | 第 3—4 卷完整，第 14 卷 public v1 |
| [memory-model.md](memory-model.md) | concurrency、happens-before、atomic、race | 第 4、8 卷 | 第 8 卷完整，第 14 卷 public v1 |
| [unsafe.md](unsafe.md) | pointer、GC/stack、cgo/asm foreign boundary | 第 6、7、11、12 卷 | 第 12 卷完整，第 14 卷 public v1 |

每条规范使用稳定 ID，如 `LANG-ASSIGN-001`、`MEM-HB-001`、`UNSAFE-PTR-001`。修改已被测试引用的条款必须附 ADR、compatibility impact 和重跑 manifest。Go 未规定、Lions implementation-defined 与 binary-incompatible 行为必须单独列出。

固定 Go 1.24.6 静态语义 heading ownership 位于
[`config/semantics/go1.24.6-static-semantics-coverage.json`](../../config/semantics/go1.24.6-static-semantics-coverage.json)，
机器检查入口为 [`utils/semantics/check_go_semantics.py`](../../utils/semantics/check_go_semantics.py)。heading
有 owner 不等于规范条款已经写完；只有 record 提升为 `verified` 并链接真实实现与 positive/negative/recovery
证据后，才可作为完成项。

第 4 卷新增的单 goroutine sequencing、MIR effect 与 compiler reordering contract 位于
[`memory-model.md`](memory-model.md)。Book 8 已补充 park/wake、mutex、channel send/receive/close 与 goroutine lifecycle 的并发
happens-before 边，并由 sync/channel exact tests 支持；race detector 与第 14 卷 public memory model 冻结仍不在当前完成声明内。
