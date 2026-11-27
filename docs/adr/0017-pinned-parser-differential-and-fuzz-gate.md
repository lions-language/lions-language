<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# ADR-0017：固定 Go parser 差分与确定性 fuzz 是 Book 2 发布门

## 状态

Accepted，2026-08-22。

## 背景

单元测试能证明已想到的 grammar path，不能证明没有漏掉真实源码形态；只跑合法 Go tree 又无法发现
Lions 过度接受错误源码。随机 fuzz 若不固定 seed、budget 和 sanitizer profile，也不能形成可重放发布
证据。

## 决定

1. oracle 固定为 Go 1.24.6 revision `7f36edc26d4e3becb6d9c9008ff00f260bb19055` 的
   `go/parser`，runner 必须验证 revision 与 VERSION。
2. positive corpus 固定为 `src/` 下排除 testdata 的 6035 个 `.go` 文件；mixed corpus 固定为三个 syntax
   testdata root 共 56 个文件。所有 acceptance 差异必须为零，不设比例阈值。
3. oracle build 的 `GOROOT`、cache 和 scratch 全部显式指向固定 source 与仓库 `out/`，不得混用宿主 Go
   archive，也不得写系统临时目录。
4. CTest fuzz smoke 固定 seed `0x4c494f4e53594e54`、2048 mutations、4096-byte limit、64 nesting 与
   8-error budget；Release 与 ASan+UBSan 执行相同 corpus。
5. lexer/parser 各暴露 `LLVMFuzzerTestOneInput` harness；固定 SDK 没有 libFuzzer runtime 时，使用仓库内
   structured mutation driver，由同一 ASan+UBSan toolchain 执行。长时 campaign 不能替代确定性 smoke。
6. `book-02-final` 必须在 Debug/Release/Sanitize 每套精确运行 7 个 Book 2 test和 18 个 Book 1 regression。

## 后果

- Go baseline 或 corpus 变化会由 revision/count/digest fail closed，需要显式迁移。
- Go parser 只充当 syntax acceptance oracle，不作为编译 fallback，不产生 Lions artifact。
- malformed-source 内部 error tree和 wording可以不同，但进程必须结束、诊断受界；合法/非法 acceptance
  不允许未分类差异。
- 差分门较重，因此普通定点开发可以先跑单元测试，发布 runner 才执行三 profile 全量。

## 验证

差分报告保存 baseline、6035/56 文件数、corpus SHA-256 和差异数组；final runner 对三个 profile 的报告
digest 一致性和零差异做二次校验。JUnit exact-set 拒绝 test 缺失、额外、skip、duplicate 和 failure。
