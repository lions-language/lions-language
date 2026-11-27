<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# Book 9 Package/Module/Build Quality Gate

> 当前状态：report schema v2 final gate已通过，`book-09-final`重新具备Book 10前置效力；v1继续保留为历史component evidence。

当前authority是`config/quality/book-09-corpus-v2.json`：v1的35项加4项S11 production/invalidation/consumer gate，共39个精确`book09.*`。
Debug、Release、Sanitize必须各39/39；manifest要求`active_tests == planned_tests`，self-test必须拒绝12种范围、corpus或预算降级。

Final runner还必须满足：

- 三棵Book 09 build tree各注册并通过Book 01—08的195项历史CTest；
- fixed Go 1.24.6 package/module/program differential的未分类差异为0；
- CLI clean/warm各10轮、ActionGraph single/parallel 10轮，normalized action、object和executable exact；
- resolver/archive/vendor corruption、credential、network、shell、publication、orphan和temporary预算为0；
- 对本次Release `lion`重新采集不少于300秒的带`--offline` token的single-package incremental/cache/program stage，不能复用
  `stage-smoke`；该token在v1未接module policy，因此本项不证明offline module build。

正式入口：

```bash
python3 utils/quality/run_book09.py --manifest-only
python3 utils/quality/run_book09.py --jobs 8
```

v1成功结果继续证明component、single-package workflow和历史回归，不得删除或重标为失败；当前
`artifacts/quality/book-09/report.json`由`book-09-final-report-v2`校验并签发Book 10 prerequisite authority。

## Report schema v2 production门槛

v2 manifest/runner必须保留全部v1回归，并新增：

- production `lion build`构建local library→library→main与diamond graph；
- dependency export metadata和`.lia`只能由production consumer读取，最终使用validated `LinkUnit`；
- non-main build check、missing package、import cycle、metadata/archive/ABI corruption负例；
- clean/warm、stable-ABI source mutation、ABI mutation各至少10轮，reverse rebuild closure exact；
- selected package/source/init、program result与固定Go 1.24.6无未分类差异；
- trace中system-Go fallback、测试producer、ambient network、single-object dependency bypass均为0；
- [`CAPABILITY-GAPS.md`](../books/09-packages-modules-build-compatibility/CAPABILITY-GAPS.md) R09-G01—G05全部为
  `closed/book-09-production`；
- consumer manifest使用`book-09-book-10-consumer-v2`，只导出实际production-integrated capability。

v2 exact set为旧35项加`book09.slice-11-local-production`、`book09.local-build-differential`、
`book09.local-build-invalidation`和`book09.consumer-v2-selftest`，合计39项planned/active；不得以chapter alias或永远PASS placeholder凑数。

2026-08-28最终证据为Debug/Release/Sanitize各39/39、Book 01—08各195/195、Release stage 300.036秒/6,258次；
`production_integrated_capabilities=7`、`gating_passed=true`，consumer v2为`ready/book-10`。workspace/MVS/network/vendor/parallel/full CLI
明确仍是Book 13 gate，不得用本次v2结果冒充完成。
