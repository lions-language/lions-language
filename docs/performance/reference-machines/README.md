# Performance Reference Machines

只有登记在本目录的隔离 runner 能签发 performance gate。每台机器建立独立 JSON，至少记录 immutable machine ID、CPU/model/microcode/topology、RAM、NUMA、storage、kernel/glibc、container image、cpuset、SMT、governor/turbo、thermal/frequency probe、load-generator placement 和 maintenance owner。

登记文件必须满足 [`../../../config/performance/schemas/reference-machine-v1.schema.json`](../../../config/performance/schemas/reference-machine-v1.schema.json)。仅放入文件还不够：runner preflight 还要匹配 hostname、process affinity、NUMA policy、governor/turbo、CPU/microcode、kernel/glibc 与 container digest；任一证据缺失都降为 `trend-only`。

容器编排层必须把不可变 image digest 通过 `LIONS_CONTAINER_IMAGE_DIGEST` 交给 runner；可变 tag 或空值不能通过 authority preflight。

登记前运行 noise qualification 与连续 baseline。硬件、microcode、kernel、BIOS、memory、container/toolchain 或关键 system library 变化时，旧/新配置必须执行 overlap run 并提升 environment version。

当前共享开发主机只用于 correctness 和趋势分析，不得登记为 release performance authority。
