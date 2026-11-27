<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Book 7 GC/Stack Quality Gate

Tracked authority 是 `config/quality/book-07-corpus.json`。它固定 20 个 slice test、19 个 chapter test，以及
conformance、torture、performance、soak-smoke、manifest 和 manifest-selftest，共 45 个 `book07.*` CTest。三种 preset
必须只选择这个 namespace，注册顺序与 manifest 完全相同。

```bash
python3 utils/quality/run_book07.py --manifest-only
ctest --preset book-07-debug
python3 utils/quality/run_book07.py --jobs 8
```

完整 runner 对 Debug/Release/Sanitize 各执行 45 项，并在每个 build tree 回归 Book 1—6。conformance report 固定两个
safepoint、26 个 root、25 类 invalid mutation 与 0 difference；torture report 固定 8192 allocations、32 forced cycles、
80-frame recursion 和 pointer adjustment 计数；performance report 的 allocation/collection/stack 三个 Lions/Go 1.24.6
kernel 只标为 `trend-only`，checksum difference 必须为 0。

CTest 中 1 秒 `book07.soak-smoke` 的 report 必须为 `classification=smoke`、自身 `gating_passed=false`，防止它被冒充为
上线前长期证据。Book 07 是开发里程碑：final runner 要求三个 profile、每 profile 的该 smoke、Book 1—6 历史回归和全部
零失败预算，随后才能生成 `artifacts/quality/book-07/report.json` 且顶层 `gating_passed=true`。部分 profile 或
`--skip-regressions` 都只能产生失败的开发报告。

7200 秒 Release soak 能力仍由 `utils/runtime/run_book07_soak.py --formal` 保留，但不阻塞尚未完成的编译器开发；它在
Book 23/pre-release 阶段与 scheduler、channel、syscall、preemption 集成结果一起执行并保存为上线证据。Book 07 report 的
`stability.prerelease` 必须明确记录 `classification=deferred`、`required_seconds=7200` 和
`required_for_book_gate=false`，不得声称长期稳定性已经验证。
