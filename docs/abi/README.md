# Lions ABI 与二进制契约索引

> 状态：Book 8 已完成 GC stack/safepoint scheduler 集成与 300 秒 stage stability，`book-08-final` 已通过；小时级证据移交 Book 23

每份 binary record 必须包含 magic、schema version、target fingerprint、endianness/word size，并对未知版本 fail closed。Go source 可以被重新编译，但官方 Go binary artifact 不属于任何 Lions ABI layer。

| 层 | Producer → Consumer | 建立/稳定点 | 计划文档 |
| --- | --- | --- | --- |
| [Call ABI v0](call-abi-v0.md) | codegen/caller → callee | `book-05-final` | symbol、slot、stack、sret |
| [LLVM lowering contract v0](llvm-lowering-v0.md) | MIR → LLVM optimizer/codegen | `book-05-final` | poison、flag、runtime call、object |
| [Object/type ABI v0](object-abi-v0.md) | compiler metadata → core runtime | `book-06-final` | value shell、descriptor、module/root record |
| [GC stack/safepoint candidate v0](gc-stack-candidate-v0.md) | compiler/object → GC/stack walker | 第 7 卷候选，第 8 卷稳定 | 双层 semantic/LLVM section、stable ID、fail closed join |
| [Scheduler runtime ABI v0](scheduler-runtime-abi-v0.md) | compiler/runtime subsystems | 第 8 卷 cooperative-only 已锁定；Book 18 按 ADR-0028/0039 增加 versioned switchable-async extension | G/M/P、wait、context、stack relocation、syscall/preemption、`auto/on/off` |
| Package/export/module ABI v0 | compiler/build/linker | 第 9 卷 | `package-format-v0.md` |
| Stdlib/compiler descriptor API | compiler/runtime → core runtime / stdlib reflect | 第 10 卷核心闭环，第 20/21 卷 public surface | `stdlib-runtime-api-v0.md` |
| cgo/Clang FFI ABI v0 | cgo translator/stub ↔ foreign code/runtime | 第 16 卷实现，第 17 卷对比 | `cgo-ffi-abi-v0.md` |
| Go asm compatibility ABI | asm translator → Lions call/GC/unwind ABI | 第 18 卷实现，第 19 卷对比 | `go-asm-compat-v0.md` |
| Directive contract registry | frontend/MIR → optimizer/runtime/linker | 第 18 卷实现，第 19 卷对比 | `directive-contract-v0.md` |
| Lions plugin/build-mode ABI | loader/linker ↔ Lions artifact | 第 18 卷实现，第 19 卷对比 | `plugin-buildmode-abi-v0.md` |
| Public ABI v1 | released toolchain/artifact | 第 23 卷 | `public-abi-v1.md` |

`book-NN-final` 只锁定已到稳定点的层。迁移 provisional format 必须提升版本、提供 rejection/migration note，并重跑 producer/consumer golden 与真实 project corpus。
