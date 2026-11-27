# Environment Manifest 规划

第 1 卷以 [`../../../config/performance/schemas/environment-v1.schema.json`](../../../config/performance/schemas/environment-v1.schema.json) 建立逐次采集的 `environment.json`，而不是提交一份会迅速过期的当前主机 YAML。记录必须包含 container image digest、kernel/glibc、toolchain digest、CPU model/cpuset、NUMA、memory limit、governor/turbo、linker 和实际传给子进程的环境变量白名单。correctness profile 与 performance authority 的静态登记分别由 quality plan 和 [`../../performance/reference-machines/`](../../performance/reference-machines/README.md) 管理。

- correctness profile 可以在满足 target 和内存下的多个 runner 执行，但每份报告必须完整记录环境。
- performance profile 必须使用固定 machine ID、exclusive cpuset 与相同 NUMA policy；不满足 isolation 的结果不具有 gating 效力。
- AArch64 使用独立 manifest，并明确 `compile-only` 或 `execution` tier。
- 更新 image/toolchain/kernel/hardware 时先运行 old/new overlap baseline，再通过 ADR 更新阈值；禁止把环境漂移当作性能改进或回归。
