# Book 1 Go Baseline Capsule

这个 capsule 只验证 pinned Go 1.24.6 benchmark 的 build、correctness oracle、输出解析与 raw-sample 采集链。`TestIntegerMixOracle` 使用独立冻结的 checksum；`BenchmarkIntegerMix` 的 timed loop 不执行 I/O，也不依赖外部 module。

它不是 Lions/Go 对比 workload，也不支撑任何性能胜负结论。后续正式 checkpoint 会冻结相同-source capsule 与双方 adapter，不能拿这里的共享主机数字拼接 release comparison。
