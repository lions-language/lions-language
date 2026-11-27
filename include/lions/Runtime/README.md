<!-- SPDX-FileCopyrightText: 2026 Lions contributors -->
<!-- SPDX-License-Identifier: LicenseRef-Lions-Project -->

# `Lions::Runtime` public headers

Runtime entry declarations, object ABI v0, operation frames, GC/stack candidate records, Book 8
scheduler candidate records, and embeddable runtime APIs live here. `SchedulerABI.h` defines the
fail-closed G/M/P/wait-node ownership contract; `Scheduler.h` exposes the single evolving registry
and deterministic run-queue/execution baseline, explicit host-thread M attachment, TLS current M/G/P,
bounded worker driving and per-M execution ownership. `Sync.h` builds semaphore/mutex/note on the unified wait protocol;
`Channel.h` owns buffered/unbuffered channel and select registration; `OSRuntime.h` owns monotonic timers and generation-tagged
Linux epoll integration. `Context.h` defines the Linux x86-64 callee-saved/SP/PC and Sanitizer-aware stack-switch contract,
including downward parked-stack relocation. Async preemption remains explicitly cooperative-only. `Lions::Runtime` is a standalone static library: it cannot
include or link a compiler component, while generated programs and independent ABI inspectors
consume it at the final link boundary.
`GoPanicABI.h` declares the v1 terminal provider entry. `ExecutionContextABI.h` and
`LanguageFrameABI.h` define the Book 10 current-G context, owner-token defer chain, panic payload,
recover owner, and return-checkpoint contract; the observable protocol is documented in
`docs/runtime-contract/language-frame-provider-v1.md`.
`MapABI.h` freezes the 40/32/24-byte v1 make/length/delete/clear frames, the 56-byte
allocation-free stable-range v1 cursor, and the same-size logical-entry v2 cursor for mutation-safe
production range. The returned map is Runtime-owned, lookup/insert retain their existing v0 frames,
and production range never exposes the leaking v0 raw iterator; see
`docs/runtime-contract/go-map-provider-v1.md`.
`ChannelABI.h` freezes the Book 10 make/measure/send/receive/close frames plus the 40-byte select
case and 48-byte select frame in v1. A null scheduler binds
to the current Scheduler goroutine when one is active, preserving Book 8 wait-node ownership across
production park/resume; blocking nil send/receive commit ownerless wait nodes so they remain parked
and deadlock-visible instead of becoming panic status. Typed channels retain the full element
descriptor and keep buffered/non-select staged payloads in Runtime-managed storage with stable owned
roots; typed copy/zero and drain/destructor cleanup replace raw pointer-bearing byte copies. Typed
non-select active-mark delivery uses managed staging and explicit wait-owned frame roots. Typed
Runtime select gives every case a managed owner and releases all losing/cancelled roots under one
shared wait identity. The select consumer provider disables nil cases, maps the winner back to the
source ordinal, and freezes default/all-nil behavior; optimized production stack relocation and
source-level select producer remain
fail-closed until exact stack maps/lowering close; see
`docs/runtime-contract/go-channel-provider-v1.md`.
`SliceABI.h` freezes the Book 10 clear and copy v1 frames. Pointer-bearing copy preserves memmove
overlap semantics while routing each element through Runtime typed-copy/write-barrier; see
`docs/runtime-contract/go-slice-provider-v1.md`.
