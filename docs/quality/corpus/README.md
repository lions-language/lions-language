# Corpus Manifest 规划

每卷使用 machine-readable `book-NN` manifest 锁定 suite、input/generator version、include/exclude、
SHA-256、target/flags、seed 和 owner。第 1 卷采用无需额外 YAML dependency 的
[`config/quality/book-01-corpus.json`](../../../config/quality/book-01-corpus.json)；后续格式必须有 schema
和 runner。随 `book-NN-final` 固定后，后卷可以增加但不能静默删除旧用例。

| Manifest | 最晚建立 | 最低内容 |
| --- | --- | --- |
| `config/quality/book-01-corpus.json` | 已建立 | vertical/golden/E2E、sanitizer、Go inventory、performance protocol、精确 CTest set |
| [`config/quality/book-02-corpus.json`](../../../config/quality/book-02-corpus.json) | 已建立 | Go syntax/test parse-only、8-seed lexer/parser fuzz、精确 CTest/Book 1 regression set |
| [`config/quality/book-03-corpus.json`](../../../config/quality/book-03-corpus.json) | 已建立并通过 | 12 个 focused case；338/342 types 单元/文件；488 selected + 2,762 classified-skipped compile 文件；三 profile 与 Book 1/2 regression |
| [`config/quality/book-04-corpus.json`](../../../config/quality/book-04-corpus.json) | 已建立并通过 | 19 个章节 case、22 个 exact test、5-case Go/MIR differential、5-pass verifier、generic baseline；三 profile 与 Book 1—3 regression |
| [`config/quality/book-05-corpus.json`](../../../config/quality/book-05-corpus.json) | 已建立并通过 | 20 个章节 case、23 个 exact test、x86-64 O0/default/O2 与 direct-call、AArch64 object/disassembly、IR/ABI/DWARF/unwind audit；三 profile 与 Book 1—4 regression |
| `book-06.yaml` | Book 6 Ch00 | object/runtime ABI 双边 matrix、复杂值与 error path |
| `book-07.yaml`—`book-08.yaml` | 各卷 Ch00 | root/GC/stack/scheduler/network stress；Book 8 按 ADR-0026 锁定 inherited evidence + 六 kernel scheduler delta；same-source readiness移交Book 10、比较移交Book 11 |
| [`config/quality/book-09-corpus-v2.json`](../../../config/quality/book-09-corpus-v2.json) | v2已建立并通过 | 39项exact set：v1 component regression + local cross-package production/ABI invalidation；workspace/vendor/offline/parallel移交Book13 |
| `book-10.yaml` | Book 10 Ch00 | builtin/slice/map/GC/scheduler capability ledger与capsule readiness；旧92/253 scope只作迁移输入 |
| `book-11.yaml` | 首轮采样前 | core runtime mandatory workload、source/input/checksum、sample和environment identity |
| `book-12.yaml` | Book 12 Ch00 | raw network package/API/provider、TCP/UDP/Unix/pure-Go DNS/netpoll fixture |
| `book-13.yaml` | 首轮采样前 | network mandatory workload、socket/load/environment identity |
| `book-14.yaml` | Book 14 Ch00 | file/I/O package/API、filesystem fixture、failure与resource lifecycle |
| `book-15.yaml` | 首轮采样前 | file workload、cache/filesystem/device profile与sample contract |
| `book-16.yaml` | Book 16 Ch00 | cgo/Clang ABI/external library/foreign runtime |
| `book-17.yaml` | 首轮采样前 | shared C fixture、Go cgo/Lions cgo behavior和performance matrix |
| `book-18.yaml` | Book 18 Ch00 | Go asm/directive/syso/build mode/plugin |
| `book-19.yaml` | 首轮采样前 | assembly/native/fallback kernel、object/ABI/build-mode comparison |
| `book-20.yaml` | Book 20 Ch00 | HTTP/TLS/JSON/encoding/SQL/common container 与 service workload |
| `book-21.yaml` | Book 21 Ch00 | fixed Go 1.24.6 remaining stdlib reconciliation |
| `book-22.yaml` | 首轮运行前 | R09 deferred module/cache/CLI closure、Tier-0/Tier-1 project、dependency digest、service workload |
| `book-23.yaml` | Book 23 Ch00 | 前二十二卷并集、fuzz、24h integrated、RC suite |

所有 skip 必须携带 compatibility status、issue、owner 和理由；未分类 skip 数为 0。各独立比较卷必须在首轮采样前冻结 workload；第 22 卷 Tier-1 与 Book 23 RC performance workload 必须在看到最终结果前冻结。
