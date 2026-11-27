# Environment Manifest 规划

第 1 卷以 [`../../../config/performance/schemas/environment-v1.schema.json`](../../../config/performance/schemas/environment-v1.schema.json) 建立逐次采集的 `environment.json`，而不是提交一份会迅速过期的当前主机 YAML。记录必须包含 container image digest、kernel/glibc、toolchain digest、CPU model/cpuset、NUMA、memory limit、governor/turbo、linker 和实际传给子进程的环境变量白名单。correctness profile 与 performance authority 的静态登记分别由 quality plan 和 [`../../performance/reference-machines/`](../../performance/reference-machines/README.md) 管理。

- correctness profile 可以在满足 target 和内存下的多个 runner 执行，但每份报告必须完整记录环境。
- performance profile 必须使用固定 machine ID、exclusive cpuset 与相同 NUMA policy；不满足 isolation 的结果不具有 gating 效力。
- AArch64 使用独立 manifest，并明确 `compile-only` 或 `execution` tier。
- 更新 image/toolchain/kernel/hardware 时先运行 old/new overlap baseline，再通过 ADR 更新阈值；禁止把环境漂移当作性能改进或回归。

## 独立仓库的构建与测试

在仓库根目录运行以下命令。LLVM SDK 使用项目锁定的 LLVM 23.0.0git 和同前缀的 Clang。`LIONS_GO_SOURCE` 指向 Go 1.24.6 源码检出（`7f36edc26d4e`），且该检出已生成 `bin/go`。质量和性能脚本也读取这个环境变量。

```bash
LIONS_LLVM_INSTALL=/path/to/llvm23
export LIONS_GO_SOURCE=/path/to/go1.24.6
cmake -S . -B out/standalone-debug -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_COMPILER="$LIONS_LLVM_INSTALL/bin/clang++" \
  -DLLVM_DIR="$LIONS_LLVM_INSTALL/lib/cmake/llvm" \
  -DLIONS_GO_SOURCE="$LIONS_GO_SOURCE"
cmake --build out/standalone-debug
ctest --test-dir out/standalone-debug --output-on-failure
```

质量清单中的章节路径引用研究仓库的书籍。检出包含 `docs/books/` 时，质量校验同时验证章节文件。

`book12.v2-completion-audit` 和 `book12.expanded-matrix-contract` 读取历史性能报告。运行这两项前，按 `config/performance/book-12-expanded-matrix*.json` 中的路径准备对应的 `out/` 报告。
