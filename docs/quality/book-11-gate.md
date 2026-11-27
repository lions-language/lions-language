<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Book 11 Quality Gate：核心运行时性能 checkpoint

> 状态：`book-11-final` 已通过；authoritative 产品性能结论由 Book 24 统一签发
> 范围：[Book 11 README](../books/11-core-runtime-performance/README.md)
> 方法：[Performance 评测方法](../performance/methodology.md)
> Authority 时点：[ADR-0040](../adr/0040-authoritative-performance-runner-at-book23.md)

## 固定输入与完成量词

唯一 core source 是 `tests/Stdlib/Inputs/book10_core_capsules.go`，SHA-256 为
`6f7dd50d4b8220c2fec04c309e68274285d5c7d0125959a8a6e6fe6ab65efd65`。Go baseline 固定为 Go 1.24.6 revision
`7f36edc26d4e3becb6d9c9008ff00f260bb19055`；slice/map/GC/scheduler checksum 分别为 `257923704`、
`294155693`、`599423733`、`446496`。

本地 gate 要求五个 mandatory family 和七个 exact series 全部存在：slice-v2、map-v2、GC、scheduler、compiler-clean、
compiler-warm、startup。Runtime family 每侧至少 2 warmup + 30 measurement；compiler clean/warm 与 startup 每侧
20 measurement。correctness mismatch、invalid、excluded 和未登记 disposition 必须为 0。

## 自动检查

```bash
cmake --preset book-11-debug
cmake --build --preset book-11-debug \
  --target lions-book10-core-capsule-producer lionsRuntime -j2
ctest --preset book-11-debug

cmake --preset book-11-release
cmake --build --preset book-11-release \
  --target lions-book10-core-capsule-producer lionsRuntime -j2
ctest --preset book-11-release

cmake --preset book-11-sanitize
cmake --build --preset book-11-sanitize \
  --target lions-book10-core-capsule-producer lionsRuntime -j2
ctest --preset book-11-sanitize

python3 -B utils/performance/run_book11.py \
  --series-root artifacts/performance/book-11-core-runtime/trend-20260901 \
  --output artifacts/performance/book-11-core-runtime/report.json \
  --check
python3 -B utils/performance/run_book11.py --schema-self-test
```

`book11.core-benchmark-protocol` 在 warmup 前检查 Book 10 input authority、两侧 production build、stack-map/provider
路径、四项 checksum、metric inventory、sink、GC distribution/resource gauge 和 scheduler blocking lifecycle。
`book11.checkpoint-report-contract` 必须拒绝 15 类 series/sample/authority/claim/tag/digest mutation。聚合器再从 raw
sample 重算 paired bootstrap、comparison、disposition 与 checkpoint digest，stored report 必须 byte-stable 等价。

## 当前 checkpoint

- 五类 family、七组 series、360/360 measurement；0 invalid、0 excluded、0 correctness mismatch；
- 五项显著 trend gap 全部有 category、profile/hypothesis、owner、rerun set 和最晚关闭卷；
- summary SHA-256：`d6d9224bf9c16e6bfa5f9a67333d41574033b707090c456aac0a966c97f24342`；
- report 设置 `trend_checkpoint_passed=true`、`gating_passed=true`、`book_tag=book-11-final`，并必须保持
  `result_classification=trend-only`、`performance_conclusion=false`。

## Book 24 Authoritative Release Gate

独占 reference machine、固定 cpuset/NUMA/governor/turbo，以及 kernel、glibc、container 和 background-noise identity
统一由 Book 24 强制。Book 24 必须在该 runner 上原样重放冻结的 workload、input、sample count、seed、metric 和 adapter；
不得用共享主机数据签发正式胜负结论，也不得因看到 trend 数字而替换 workload 或降低样本量。

Book 11 authority 缺失记录为 G11-006 `deferred-book24`，不阻塞本卷 `gating_passed=true`。这表示工程比较 checkpoint
已完成，不表示 authoritative 产品性能结论已完成。
