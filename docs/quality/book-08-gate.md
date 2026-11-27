<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Book 8 Scheduler/Concurrency Quality Gate

Authority 是 `config/quality/book-08-corpus.json`：12 个 slice、19 个 chapter、conformance、stress、performance、soak-smoke、manifest 与
self-test，共 37 个 `book08.*`。Debug/Release/Sanitize 必须各 37/37，并各回归 Book 7 safepoint/stack integration 2/2。

性能门按 ADR-0026 执行：继承并校验 Book 5/6/7 Release evidence；Book 8 delta 固定六项 spawn/yield/channel/mutex/select/timer，
每侧 30 个随机配对样本。完整 same-source 五类 checkpoint 的 readiness/正式比较已版本化移交 Book 10/11，不再是 Book 8 final 的伪前置项。
稳定性门按 ADR-0027/0039 执行：阶段证据固定 300 秒；原 14400 秒 prerelease profile 后移到 Book 23。

```bash
python3 utils/quality/run_book08.py --manifest-only
python3 utils/quality/run_book08.py --jobs 8
```

一秒 smoke 的 `gating_passed=false`，不得冒充 stage。Runner 在完成三 profile 与 Book 7 回归后，直接使用本次 Release binary
执行五 workload/300 秒 stability；只有这份 `classification=stage` evidence、inherited evidence 和 Release scheduler delta 全通过才签发
`book-08-final` report。Report 同时必须记录 `prerelease_soak.classification=deferred`、`closing_book=14`，不得声称四小时长期稳定性
已经验证。Async preemption 支持等级固定为 cooperative-only。

2026-08-27 v2 final report 已通过：三 profile 111/111、Book 07 回归 6/6；stage elapsed 300.025 秒，7793 iterations、
38965 workload runs，correctness/lost-wakeup/crash-timeout/sanitizer failure 均为 0；14400 秒 prerelease ledger 为 deferred/Book 23。
