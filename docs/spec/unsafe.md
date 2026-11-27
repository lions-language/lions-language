# Lions Unsafe Specification

> 状态：Book 6 已稳定 layout query 与同步 raw-pointer 最小边界；GC/stack、FFI、assembly 规则仍分别由第 7、11、12 卷完成

## 1. Sizeof、Alignof 与 Offsetof

三个 query 都必须来自当前 compilation target 的 `DataLayout`，不能用 compiler host 的 `sizeof` 推断 cross target。
`Sizeof(T)` 返回 type ABI size，`Alignof(T)` 返回 ABI alignment，`Offsetof(T.field)` 返回 field 在 containing object
中的 byte offset。它们的结果类型是 target `uintptr`；不存在 field、incomplete/invalid type 或 overflow 必须诊断，
不能返回猜测值。

Book 6 x86-64 object ABI 固定 `String` 为 16 bytes、`Slice` 为 24 bytes；slice 的 length/capacity offset 分别是 8/16。
这些数字是当前 target 的双边验收结果，不是所有 target 的语言常量。源码锚点是
`ObjectABI.h` 的 standard-layout record 与 `Book06Test::chapter16`。

## 2. Pointer 与 uintptr conversion

typed pointer/`unsafe.Pointer` 到 `uintptr` 的 conversion 只保存当时的数值地址；`uintptr` 不是 managed pointer，不延长
对象 lifetime，也不能作为 GC root。反向 conversion 只有在原对象仍 live、地址没有越过有效 object boundary、且中间
没有发生使 raw address 失效的事件时才可解引用。

Book 6 runtime 没有 moving GC，测试只承诺同一同步表达式范围内的 live pointer 数值 round-trip。以下行为尚未授权：

- 把 `uintptr` 跨 safepoint、allocation、callback 或 blocking transition 保存后再恢复；
- 构造 object 外地址，或从一个 object 的 provenance（来源身份）跨到另一个 object；
- heap/global/foreign state 保存指向未来可移动 goroutine stack object 的 pointer；
- 把 native C++ local 中的 managed pointer 视为自动 root。

## 3. String/Slice helper

`String`/`Slice` 形式的 unsafe helper 仍必须检查 nil/length/capacity 与 multiplication overflow。由 raw pointer 构造
non-empty value 时 data 不能为 null；slice 必须满足 `len <= cap`。helper 不授予 backing object lifetime，也不允许
写 string literal/immutable storage。越界与失效 pointer 是程序错误，不得依靠 host segmentation fault 充当诊断。

## 4. GC、FFI 与 assembly 未完成边界

第 7 卷必须定义 base/interior pointer、safepoint、moving stack、pin、`Root<T>`/`HandleScope` 与 write barrier；第 11 卷
定义 foreign enter/exit、callback、blocking call 和 thread attachment；第 12 卷定义 Go assembly frame、
`FUNCDATA/PCDATA`、`nosplit` 与 pointer liveness。Book 6 不能提前把任何 native frame、raw pointer 或 descriptor field
描述成在这些边界上安全。

任何 unsafe 能力都必须同时给出 compiler rule、runtime rule、negative test 和 sanitizer/verifier 覆盖。仅在 C++
实现中“当前可用”不构成 Lions 规范保证；未知行为默认拒绝，而不是默认为 implementation-defined。
