# Go 1.24.6 Baseline

本目录登记官方 Go 1.24.6（commit `7f36edc26d4e`）baseline 的 source/toolchain digest、download/build provenance、target、environment、commands、PGO training input、binary hash 和 raw result link。

Go baseline 必须与 Lions release candidate 在同一 reference machine、同一 source revision、functional input、external dependency、link policy 和 randomized A/B series 中采集。历史数据不能与新 Lions run 拼成 release comparison。

Go 或 system dependency rebuild 即使版本字符串不变，也必须以 artifact digest 区分 baseline series。

第 1 卷 [`book-01-go-baseline.json`](../../../../config/performance/book-01-go-baseline.json) 是 harness control：它同时锁定完整 Go commit、clean source tree、`VERSION`、`bin/go`、`compile`、`link` digest 和 `GOROOT/GOTOOLDIR`，然后从单独构建的 test binary 采集 30 个样本。当前 `bin/go` 的原始 build command 不可恢复，且运行主机是共享环境，因此结果只能标为 `trend-only`，不能拼入第 8/14 卷的正式 A/B series。

正式 baseline 必须在 reference machine 上用可审计 bootstrap/build command 重新产生 Go toolchain，并与 Lions candidate 同一轮随机交错；“版本相同”或历史 Book 1 数值都不能替代这一步。
