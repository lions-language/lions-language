# Performance Threshold 版本管理

当前数字来自语言章程的 release objective，状态为 draft。第 1 卷建立 harness 后只允许记录 baseline；第 22 卷在最终测量前通过 ADR 锁定 real-app project/input/load/weight；第 23 卷执行。

阈值文件应记录 version、metric direction、baseline digest、sample/CI method、practical threshold、owner、批准 ADR 和生效 release。调整规则：

- 提高要求：performance ADR + old/new overlap report。
- 降低要求或豁免 primary gate：language charter 重新审批 + 用户影响 + 到期日期，不能永久静默豁免。
- 环境变化：先 overlap，不直接移动阈值。
- workload correctness 变化：重新冻结 corpus，不沿用旧 performance series。
