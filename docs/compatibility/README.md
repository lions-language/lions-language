# Go 1.24.6 兼容性清单

[`go1.24-manifest.yaml`](go1.24-manifest.yaml) 是 production v1 源码兼容范围的 machine-readable source of truth。它将“兼容任意 Go 源码”限定为可验收命题：固定 Go 1.24.6、Linux x86-64 和相同外部 native dependency，官方 `go build`/`go test` 能从源码处理的 project，Lions 也必须不改源码处理。

手工范围契约与自动观测结果分层保存：[`go1.24.6-linux-amd64-policy.json`](../../config/compatibility/go1.24.6-linux-amd64-policy.json) 给 source kind、directive 和 build mode 分配状态与 owner；[`inventory/go1.24.6-linux-amd64.json`](inventory/go1.24.6-linux-amd64.json) 是从固定 clean Go tree 生成的计数、分类和 digest。前者变更必须 review，后者不得手改，二者都由 manifest 的 `generated_inventory` 锁定。

## 状态语义

- `v1-required`：源码或工具行为是 release blocker。
- `binary-incompatible`：允许从源码重建，但拒绝官方 Go binary artifact。
- `target-inapplicable`：固定 target 不选择该源码；不是兼容缺口。
- `post-v1-target`：只在对应平台升级为 production target 时成为 blocker。

manifest 不再用 `v1-partial` 表示“只实现常用子集”。完整 Go 1.24.6 public stdlib surface、cgo source form、Go assembly 和已知 compiler directive 都属于 v1。遇到实现困难时应记录 bug 和 owner，不能把条目静默降为 unsupported。

## 两条互不矛盾的边界

1. 源码兼容：`.go`、`import "C"`、cgo/SWIG native companion、Plan 9/preprocessed assembly、directive、`go.mod/go.sum/go.work` 和 build mode 在编译期映射到 Lions native mechanism。
2. 二进制不兼容：官方 Go compiler 生成的 `.a`、`.o`、export data、runtime ABI、build cache 和 plugin binary fail closed；project 中 target-compatible `.syso` 是明确支持的 external native object，不属于 Go compiler binary ABI。

兼容转换不得带来仅为兼容身份存在的 runtime adapter/dispatch。等价输入必须产生相同 canonical IR，或通过 [`../performance/performance-charter.md`](../performance/performance-charter.md) 的零兼容税评测。

## 清点与回填责任

- 第 1 卷锁定 Go source inventory、directive inventory 与 corpus digest。
- 第 2—4 卷回填 syntax、semantics、MIR execution mapping。
- 第 9 卷回填 module/workspace/build behavior。
- 第 10 卷回填完整 stdlib package/API/source selection。
- 第 11 卷回填 cgo/Clang/foreign transition。
- 第 12 卷回填 Go assembly、directive、system object、build mode/plugin。
- 第 13 卷用真实 Go project corpus关闭源码兼容差异。
- 第 14 卷只从同一份 manifest 和同一 release commit 生成最终 compatibility report。

第 1 卷 inventory 将 `api/go1.txt` 至 `api/go1.24.txt` 规范化为 Linux/amd64、`CGO_ENABLED={0,1}` 的冻结 API ledger，并把 `except.txt` 单独计数而不静默删除。冻结 ledger 不是“当前源码实际导出的 API”本身；第 10 卷必须用 `cmd/api` Walker 等价机制生成 actual exported API matrix，再同时满足 ledger、actual source 和 `go list std`。任何 skip 必须有状态、理由、issue 与 owner；未分类 skip 的 release budget 为 0。

重生成和严格检查入口：

```bash
python3 utils/compatibility/generate_go_inventory.py \
  --details artifacts/quality/book-01/go1.24.6-linux-amd64-inventory.detail.json
python3 utils/compatibility/generate_go_inventory.py --check --verify-api
```
