# Lions Architecture Decision Records

ADR（Architecture Decision Record，架构决策记录）保存已经影响多卷实现、不能只靠局部代码表达的决定。正文解释决策，ADR 固定状态、后果和变更条件。

| ADR | 状态 | 决定 |
| --- | --- | --- |
| [0001](0001-go-source-compatibility-and-binary-boundary.md) | Accepted | Go 1.24.6 完整源码兼容，Go compiler/runtime 二进制不兼容 |
| [0002](0002-single-evolving-compiler-and-strict-gates.md) | Accepted；卷数由 ADR-0039 修订 | 单一演进式 compiler、严格顺序和分层稳定点 |
| [0003](0003-staged-performance-evidence.md) | Accepted；编号由 ADR-0039 修订 | 性能从早期持续测量，独立比较卷和最终 gate 分层 |
| [0004](0004-component-dependency-dag-and-runtime-isolation.md) | Accepted | CMake 强制 component DAG、Parse/Sema 分离与 Runtime 隔离 |
| [0005](0005-immutable-invocation-session-and-query-seam.md) | Accepted | 不可变 Invocation、单次 Session 与 non-caching query/provider 接缝 |
| [0006](0006-session-local-source-identity-and-half-open-spans.md) | Accepted | Session-local 源码实例、FileID + byte offset 与同文件半开 span |
| [0007](0007-structured-diagnostic-record-and-engine-policy.md) | Accepted | 结构化诊断 record、engine policy、consumer/render 分离 |
| [0008](0008-source-backed-token-buffer-trivia-and-semicolon-normalization.md) | Accepted | source-backed TokenBuffer、lossless trivia、分号规范化与词法恢复 |
| [0009](0009-session-local-immutable-arena-ast.md) | Accepted | Session-local immutable arena AST、受检单 parent 树、访问与 dump 边界 |
| [0010](0010-bounded-recursive-descent-parser-and-synchronization.md) | Accepted | 有界 recursive descent、显式同步恢复与 source/compiler failure 分离 |
| [0011](0011-semantic-side-tables-and-error-type-recovery.md) | Accepted | 两遍 Sema、不可变 AST 外的 semantic side table 与 Error type 恢复 |
| [0012](0012-provisional-typed-hir-and-verified-mir.md) | Accepted | provisional typed HIR、强制 MIR verifier 与 short-circuit fail-closed 边界 |
| [0013](0013-verified-llvm-and-atomic-object-publication.md) | Accepted | LLVM 双重 verifier、语义安全整数 lowering 与原子 object 发布 |
| [0014](0014-source-derived-go-grammar-coverage.md) | Accepted | 从固定 Go 1.24.6 规范派生并机器校验完整 grammar coverage ownership |
| [0015](0015-pinned-go-unicode-and-byte-source-locations.md) | Accepted | 固定 Go Unicode 分类、严格 UTF-8 前进与 byte-based physical location |
| [0016](0016-lossless-complete-syntax-tree.md) | Accepted | 完整 Go syntax 使用 source-backed lossless tree，旧 AST pipeline 仅作回归边界 |
| [0017](0017-pinned-parser-differential-and-fuzz-gate.md) | Accepted | 固定 Go parser 零差异、确定性 fuzz 与三配置 exact gate |
| [0018](0018-session-local-package-semantic-query-and-coverage.md) | Accepted | Session-local package semantic query、显式恢复产物与固定 Spec 静态语义 coverage |
| [0019](0019-source-backed-semantic-core-and-minimal-importer.md) | Accepted | Source-backed semantic core、dense identity、exact constant 与最小 source importer |
| [0020](0020-typed-hir-place-mir-and-phase-verification.md) | Accepted | production typed HIR、place-based MIR、effect、phase verifier 与 analysis invalidation |
| [0021](0021-package-local-generic-monomorphization-baseline.md) | Accepted | 包内 concrete generic instance 与 full monomorphization correctness baseline |
| [0022](0022-target-derived-layout-call-abi-and-conservative-llvm-lowering.md) | Accepted | Target-derived layout、Call ABI v0 与保守 LLVM lowering |
| [0023](0023-versioned-runtime-declaration-and-convergent-safepoint-marker.md) | Accepted | Versioned runtime declaration 与 convergent safepoint marker |
| [0024](0024-llvm-stackmap-with-lions-semantic-side-table.md) | Proposed | LLVM physical stack map 与 Lions semantic root side table 的双层 candidate |
| [0025](0025-unified-park-wakeup-and-cooperative-preemption.md) | Accepted for Book 08 | channel/select/sync/timer/netpoll 统一 wait publication；roots-first syscall；cooperative-only preemption |
| [0026](0026-book08-scheduler-delta-and-book10-same-source-checkpoint.md) | Accepted；时点由 ADR-0039 修订 | Book 08 scheduler delta；完整 same-source core checkpoint 由 Book 11 关闭 |
| [0027](0027-stage-stability-and-post-feature-complete-soak.md) | Accepted；终点由 ADR-0039/0041 修订 | 阶段稳定性与 Book 24 feature-freeze/prerelease 长测分层 |
| [0028](0028-book12-switchable-async-preemption.md) | Accepted；owner 由 ADR-0039 修订 | Book 18 关闭 Linux x86-64 完整异步抢占与 `auto/on/off` contract |
| [0029](0029-versioned-export-metadata-and-importer-monomorphization.md) | Accepted | 自有versioned export metadata、persistent definition/type identity与importer full monomorphization |
| [0030](0030-lions-archive-and-deterministic-link-unit.md) | Accepted | 自有 `.lia` package archive、member integrity/atomic publication与deterministic LinkUnit |
| [0031](0031-action-identity-content-cache-and-bounded-execution.md) | Accepted | versioned ActionID/content cache、per-action dedup与bounded deterministic ActionGraph executor |
| [0032](0032-canonical-manifest-records-and-module-graph.md) | Accepted | 四种manifest record、coexistence priority与唯一canonical ModuleGraph input |
| [0033](0033-controlled-module-resolution-fetch-and-offline.md) | Accepted | MVS、受控fetch/checksum、private policy、vendor/offline与atomic module content store |
| [0034](0034-book09-local-build-backbone-and-book13-toolchain-closure.md) | Accepted；owner 由 ADR-0039 修订 | Book 09只关闭本地跨package编译骨架；完整工具链由Book 22关闭 |
| [0035](0035-descriptor-and-dynamic-call-abi-v1.md) | Accepted / implementing | Descriptor ABI v1、canonical compiler emission与Dynamic-call frame/plan |
| [0036](0036-structured-portable-generic-body-v1.md) | Accepted / implemented | Structured portable generic CFG、checked private closure 与 importer full mono |
| [0037](0037-typed-portable-generic-body-v2.md) | Accepted / implemented | Typed portable generic CFG、persistent direct/method call 与 importer full mono |
| [0038](0038-book10-prioritized-stdlib-and-post-performance-long-tail.md) | Superseded by ADR-0039 | 已废止的 Book 10 92/253 标准库优先级切分；仅保留历史证据 |
| [0039](0039-twenty-three-volume-runtime-io-and-native-comparison-roadmap.md) | Accepted；编号由 ADR-0041 修订 | 原二十三卷路线；core/network/file/cgo/assembly 分阶段实现与对比，服务/长尾标准库后置 |
| [0040](0040-authoritative-performance-runner-at-book23.md) | Accepted；时点由 ADR-0041 修订 | 中间比较卷以 trend checkpoint 完成；独占 reference runner 与最终性能结论由新 Book 24 签发 |
| [0041](0041-twenty-four-volume-core-performance-optimization-roadmap.md) | Accepted / implementing | 插入 Book 12 核心性能优化卷，原 Book 12—23 顺延，最终 authority 移至 Book 24 |

## 状态

- `Proposed`：可讨论，不能作为已稳定实现前提。
- `Accepted`：已经批准，所有后续实现必须遵守。
- `Superseded`：被新 ADR 替代，必须链接替代项和迁移记录。
- `Rejected`：保留被否决方案及原因，避免重复讨论。

修改 Accepted ADR 时，不直接重写历史结论。新增 ADR 说明替代关系、compatibility/performance impact、migration plan 和需要重跑的 corpus。
