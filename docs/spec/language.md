# Lions Language Specification

> 状态：`book-03-final`；Go 1.24.6 固定范围内的源码静态语义已通过验收  
> 目标：Go 1.24 grammar 与 production-v1 核心语言语义  
> 完整责任：第 2 卷完成词法/语法，第 3—4 卷完成静态与执行语义，第 14 卷冻结 v1

## 规范边界

Lions 源文件使用 `.go` 后缀，词法和 grammar 以固定的 Go 1.24 基线为准。Lions 使用自己的 compiler、ABI、runtime、module 与 standard library。cgo、Go assembly 与 directive 的源码形式属于兼容输入；Go object、export data、runtime ABI 和 plugin binary 的二进制兼容不属于本规范。

规范条款只允许三种状态：`normative`、`implementation-defined`、`TODO`。`TODO` 条款必须在 compatibility manifest 中表现为未完成，不能由实现行为反向变成事实标准。

## 规范章节状态

固定 Go 1.24.6 `doc/go_spec.html` 是当前 normative language baseline；Lions 不在本文件复制一份容易漂移的
规范正文。第 2 卷已经锁定 source text、Unicode、token、literal、comment、semicolon insertion 与 grammar；
第 3 卷已经锁定 declaration/scope/import、type identity/underlying type/method set/interface、untyped constant、
representability/conversion/operator、多值/assignment/call/builtin、statement/control flow、type parameter/type set/
inference/instantiation、package initialization 与入口约束。

第 4 卷 expression evaluation order 与 HIR/MIR 可观察执行语义已经形成设计正文与
[`memory-model.md`](memory-model.md) 草案，但在实现、差分与 pass verifier 通过前仍为 `TODO`。第 6—12 卷负责的
runtime panic、内存布局、unsafe/cgo/assembly/module/ABI 行为也仍为 `TODO`。Go 未规定、Lions implementation-defined 和明确
binary-incompatible 的行为在对应卷落地时继续写入本规范索引；不得反向改变已经通过 Book 2/3 gate 的语法或
静态语义。

## 验收关系

- 每个 grammar production 必须映射到第 2 卷 coverage matrix 和 parser test。
- 每个静态语义条款必须映射到第 3 卷 checker/test category。当前
  [`config/semantics/go1.24.6-static-semantics-coverage.json`](../../config/semantics/go1.24.6-static-semantics-coverage.json)
  已将固定 Spec 的 128 个二/三级 heading 闭合分类为 108 个静态语义范围与 20 个卷外责任，并映射第
  00—18 章，19 条记录全部为 `verified`。12 个 focused case 与 338 个 types 单元均为零差异；3,250 个
  compile 文件已逐文件分类，其中 488 个 `go/types` 类型错误单元由 Lions 零差异执行，其余 2,762 个保留
  非本卷单文件类型检查责任的排除理由。
- 每个可观察执行条款必须映射到 MIR interpreter 或 compiler/runtime differential。
- [`../compatibility/go1.24-manifest.yaml`](../compatibility/go1.24-manifest.yaml) 决定 production v1 是否承诺某项能力；本文件定义已承诺能力的语义。
