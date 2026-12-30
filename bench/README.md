# IPC benchmark: four-layer comparison

`bench/run_bench.sh` runs four layers on the same host and prints their IPC
costs side by side:

| layer | what runs | primitive | metric |
|---|---|---|---|
| native Linux | `bench/linux_native_ipc.c` | `AF_UNIX SOCK_SEQPACKET` ping-pong / `eventfd` | ns/op |
| easyrt base-linux | `easyrt/tests/bench_ipc.rs` | same socketpair / eventfd through the seL4 ABI mock | ns/op |
| seL4 | `bench/sel4/*` (single core) and `bench/sel4smp/*` (SMP4) | seL4 `Call`+`ReplyRecv` | cycles/op |
| easyos | `ktest --cfg mcbench` (standalone root task via `-initrd`) | seL4 ABI `Call`+`ReplyRecv` | cycles/op |

## What each row measures

- **Linux native / base-linux (ns/op):** a full parent↔child `Call`+`ReplyRecv`
  round-trip over `AF_UNIX SOCK_SEQPACKET` (write+read both ways), plus a
  same-thread `eventfd` signal+wait. These are process-level transports, not a
  kernel IPC fastpath, and use `CLOCK_MONOTONIC`. Compare these two rows with
  each other only; base-linux should sit within a few percent of native Linux.

  **Why base-linux is slower than the KVM guest here (and why that is not a
  bug or a regression):** base-linux (`easyrt/src/linux.rs`) is a development
  / CI / cross-arch *mock* of the seL4 ABI on Linux, not a fast IPC runtime.
  Its endpoint/session IPC is emulated with `AF_UNIX SOCK_SEQPACKET` writes and
  reads, so one `Call+ReplyRecv` round trip pays Linux's cross-process wake-up
  and copy cost (~10–22 µs). Inside a KVM guest, easyos runs its real
  microkernel fastpath (hundreds of cycles, ~0.2–0.4 µs), because KVM only
  virtualises hardware — guest syscalls still execute the guest kernel
  directly. CPU-bound code, `mmap`/shared memory and file/network syscalls in
  base-linux are native Linux speed; only blocking IPC is emulator-bound.
  base-linux is kept as the functional / cross-architecture (ARM hosts without
  `/dev/kvm`) test backend and for easyrt's own `base_linux_regress.sh`, not as
  a performance target. The `cycles/op` rows (seL4 vs easyos) are the only
  numbers used to judge kernel performance.
- **seL4 single-core (cycles/op):** prebuilt `sel4bench` `JSON OUTPUT`:
  `seL4_Call` / `seL4_ReplyRecv` means for `bench/sel4/` (non-MCS) and
  `bench/sel4mcs/` (`KernelIsMCS=ON`, same sel4bench sources — semantically
  the equivalent reference for easyos, which is MCS).
- **easyos notification signal (`ntfn-signal`):** `MCBENCH ntfn-signal
  send_cycles=...` is a single-thread `SysSend` loop on a notification cap
  (first Send Idle->Active, the rest the Active badge-OR path; seL4
  `CONFIG_SIGNAL_FASTPATH` `fastpath_signal`). UP kernel, 1 vCPU, pinned
  `0,2,4,6`: ~200-215 cycles/Send with the fastpath vs ~406 cycles/Send
  without it (generic invocation decoder slow path). seL4-MCS sel4bench
  `seL4_Send` (same_vspace=False) is ~5021 cycles, but that row measures a
  different operation (Send to an Endpoint, `SIGNAL_FASTPATH` off in the
  upstream image) and is not directly comparable.
- **easyos same-vspace vs cross-vspace:** `ktest --cfg mcbench` prints two
  sel4bench-caliber rows: `MCBENCH sel4bench` (client and server share the
  monitor's VSpace, `same_vspace=True`) and `MCBENCH sel4bench-cross` (the
  client runs in its own VSpace with the same image frames + clock page
  mapped, `same_vspace=False`). The cross row is the like-for-like comparison
  against seL4's `Same vspace? = False` rows: both sides switch CR3 with PCID
  per IPC (no TLB flush).
- **seL4-SMP / easyos (per-pair cycles/op):** N independent `Call`+`ReplyRecv`
  pairs, pair k pinned to AP core k+1, BSP (core 0) as monitor. One op is one
  full Call+ReplyRecv round-trip, measured in host TSC cycles. Both sides use
  the same topology (seL4's patched SMP benchmark in `bench/sel4smp/` and
  easyos's `ktest/src/tests/mcbench.rs`). seL4-SMP is a big-lock kernel; easyos
  uses per-core scheduling state, so the gap widens with concurrency.

Cycles/op and ns/op are not directly interchangeable (host TSC ≈ 2.19 GHz on the
reference KVM host, i.e. ~1 cycle ≈ 0.46 ns), and the Linux primitives are a
different mechanism from the seL4 ABI. Report the four rows as two comparable
pairs rather than one mixed ranking.

## Unified-timer benchmark (2026-12-30): same timer macro on both sides

All sel4bench x86_64 modules were rebuilt with the same timer sequence as
easyos mcbench (`lfence;rdtsc` / `rdtscp;lfence`; see
`bench/sel4bench-timer-unified.patch`) and the seL4-MCS image was re-run
(`bench/sel4mcs-unified.json`). easyos has matching measurements in
`ktest --cfg mcbench` (`MCBENCH aligned ...`, same algorithm per module:
per-run samples, median after subtracting the module's own overhead = min of
two consecutive `READ_CCNT`s). Same host, UP kernel / 1 seL4 core, median
cycles/op:

| metric | seL4-MCS (unified timer) | easyos (unified timer) | ratio |
|---|---|---|---|
| IPC seL4_Call (same vspace) | 672 | 617-664 | 0.92-0.99x (faster) |
| IPC seL4_ReplyRecv (same vspace) | 570 | 620-643 | 1.09-1.13x (sum with Call ~equal) |
| IPC seL4_Call (diff vspace) | 672 | 1040-1053 | 1.55-1.57x (2x CR3 write) |
| IPC seL4_ReplyRecv (diff vspace) | 574 | 1039-1048 | 1.81-1.83x (2x CR3 write) |
| Scheduler: thread yield | 5018 | 646 | 0.13x faster |
| Scheduler: signal to high prio | 5017 | 912 | 0.18x faster |
| Scheduler: signal to low prio | 575 | 168 | 0.29x faster |
| Fault round trip (UD exception -> ReplyRecv) | 7376 | 7376-7434 | 1.00-1.01x (equal) |
| Notification Send fastpath (`ntfn_send`) | 608 | 202 | 0.33x faster |
| Page map 1 page (Mapping phase) | 1511 | 874-960 | 0.58-0.64x faster |
| Sync producer/consumer (bin_sem + cv) | 5985 | n/a (userspace lib) | |
| Sync broadcast (25 waiters) | 10384 | n/a (userspace lib) | |
| 19-op opbench | all <= easyos | 19/19 | all faster/equal |

Notes:
- After unifying the timer, the earlier "yield/signal much faster" numbers are
  still faster, but now because of the measured path itself: sel4bench's
  scheduler/signal rows time a thread switch / two-thread round trip with the
  same lfence timer, while the easyos aligned rows use the same algorithm; the
  remaining easyos advantage on signal_low (168 vs 575) is the notification
  fastpath + scheduler wakeup cost.
- Real remaining x86 gaps: `seL4_ReplyRecv` (+11%), diff-vspace Call/ReplyRecv
  (+56%/+83%) and `fault round trip` (+6%).
- **Cross-VSpace CR3 cost (x86_64, 2026-12-30 re-measure):** on this KVM host a
  `mov cr3` with PCID+NOFLUSH costs ~190 cycles (`mov` 189 + bitmap 46 in the
  kernel path); the fastpath does 2 of them per cross-VSpace round trip (Call
  switches to the server VSpace, ReplyRecv switches back), so cross-VSpace IPC
  is ~1040 cycles vs ~620 for same-VSpace (no CR3 write). The fastpath itself
  was broken down with rdtsc: cap lookup 40, lock 25, checks 189, transfer 52,
  switch 29, restore 68. seL4's `same_vspace` and `diff_vspace` rows are both
  672 because seL4 uses `CONFIG_KERNEL_SKIM_WINDOW`, which writes CR3 on every
  syscall entry and exit regardless of VSpace; easyos only writes CR3 when the
  VSpace actually changes (so same-VSpace is faster, and cross-VSpace pays the
  real switch cost). Removing that switch would weaken address-space isolation
  and is not a semantic deviation we are willing to take; the difference is a
  mechanism/measurement-caliber difference, not extra kernel bookkeeping.
- **Timestamp-placement asymmetry of the sel4bench IPC rows.** sel4bench's
  Call row spans client Call start -> server ReplyRecv end, its ReplyRecv row
  spans server ReplyRecv start -> client Call end, and each subtracts its own
  NOP overhead; the two rows are therefore not two equal halves and their
  split (672 / 570 = 1242 total) depends on where the two threads stamp the
  clock. easyos stamps both rows as full round trips (638 / 639 = 1277). The
  placement-invariant quantity is the **sum** Call + ReplyRecv: seL4 1242 vs
  easyos 1277 (+2.8%), i.e. the same-vspace round trip is within 3% of seL4,
  and the per-row 672-vs-638 / 570-vs-639 differences are mostly the
  timestamp split. Same for diff-vspace: seL4 672+574 = 1246 vs easyos
  1048+1049 = 2097 (+68%), which is the real remaining x86 gap.
- The easyos `call_rt`/`rr_rt` rows are full round trips (client Call
  start..end / server ReplyRecv start..end) with the same NOP wrapper
  subtracted from both. sel4bench's IPC rows instead subtract different NOP
  overheads for the Call row (`CALL_OVERHEAD`) and the ReplyRecv row
  (`REPLY_RECV_OVERHEAD`) and take the cross-thread end-start span; this
  asymmetry is why sel4bench reports ReplyRecv 570 < Call 672 while easyos
  reports both ~635-640. A fully identical cross-thread IPC metric is the
  remaining alignment item; until then treat the easyos IPC rows as an
  upper bound and the ReplyRecv gap as unresolved.
- sel4bench Sync is a userspace library benchmark (bin_sem/cv over
  notifications); easyos has no microkernel counterpart.

## What is measured with the same methodology (same caliber)

Only these comparisons use the same timer sequence and the same NOP-subtraction
on both sides:

- **19-op opbench** (`bench/sel4-opbench` vs `MCBENCH misc`): both use
  `lfence;rdtsc` / `rdtscp;lfence`, 8 warmup + 64 samples, dedicated 4 MiB
  untyped, no NOP subtraction (the timed body is the syscall itself; the
  easyos/seL4 wrapper difference is the 2-instruction `syscall` vs C call,
  identical on both sides because both are compiled from the same loop shape).
- **IPC Call / ReplyRecv** (same and diff vspace): both time one round trip
  with their own wrapper and subtract the NOP-syscall overhead measured with
  the same wrapper (`DO_NOP_CALL` / `mcb_nop_call`).
- **Notification Send fastpath**: both `lfence;rdtsc` + NOP subtraction.

Everything based on sel4bench's `SEL4BENCH_READ_CCNT` (`cpuid;rdtsc;cpuid`,
~7180 cycles per read on the reference host) is **not** directly comparable to
easyos mcbench's `lfence;rdtsc`/`rdtscp;lfence` (~33 cycles per read): that
covers the sel4bench scheduler/fault/page_mapping rows and the `ntfn-signal`
vs `Signal overhead` mismatch. Use the same-caliber rows above for judging
kernel performance; the others are kept for reference only.

## Running

All benchmark runs are executed in GitHub Actions on a KVM runner — do not run
them on the shared dev host/pod. Trigger `.github/workflows/benchmark.yml`
manually (Actions tab or `gh workflow run benchmark.yml`), or via a PR / version
tag. The job runs the four-layer script on the same runner, writes a summary
table to the job summary, and uploads `bench.log` + `bench-summary.md` as the
`benchmark-kvm` artifact. The script prints `BENCH ...` lines that the workflow
parses for the gate and summary; no result is accepted without an easyos
`pairs=1` and single-core `call_rt`/`rr_rt` measurement.

For a kernel change, use `.github/workflows/bench-ab.yml`
(`gh workflow run bench-ab.yml -f base_ref=<before> -f cand_ref=<candidate>`).
Runner speed drifts 15–30% between GitHub Actions jobs, so that workflow builds
both kernels and runs them interleaved (`base, cand` then `cand, base` per
round) on the same runner and reports the medians for `call_rt`/`rr_rt` and
1/2/3-pair throughput. Use the A/B workflow — not two separate benchmark runs —
to prove a kernel optimization.

For ad-hoc repro on a dedicated KVM machine (not the shared pod):

```
BENCH_CPUS=0,2,4,6 BENCH_ROUNDS=3 bash bench/run_bench.sh
```

When `BENCH_CPUS` is unset the script uses every CPU in its affinity mask (the
CI runner's full set). Pin qemu to distinct physical cores on multi-socket
hosts. Without pinning, two guest vCPUs can share the two SMT threads of one
physical core (or straddle NUMA), and throughput drops nondeterministically.

Requirements: `gcc`, `rustc` with the `x86_64-unknown-none` target (for the
kernel and mcbench root task), `qemu-system-x86_64` with KVM, and the prebuilt
seL4 images under `bench/sel4/` and `bench/sel4smp/`.

## easyos mcbench details

`ktest/src/tests/mcbench.rs` is compiled as a standalone root task with
`--cfg mcbench`; it is not part of the regular ktest suite. It creates N
server/client pairs with round-robin scheduling contexts pinned to cores 1..N,
runs 20,000 `SYS_CALL`s per client after all servers report ready, and prints:

```
MCBENCH pairs=1 core=1 cycles/op=... ns/op=...
MCBENCH pairs=2 core=1 ...
...
```

`ns/op` uses a TSC frequency calibrated against the 100 Hz clock page. The
monitor polls with `SYS_YIELD` so the BSP does not starve its own core.

- **seL4 opbench (`parse_sel4_json.py opbench`):** `bench/sel4-opbench/`
  (sel4bench-MCS x86_64 image with the extra `opbench` app) runs the exact same
  19 kernel-operation loops as easyos `MCBENCH misc`, with the same
  `lfence;rdtsc` / `rdtscp;lfence` sequence and 8 warmup + 64 timed samples per
  op. `run_bench.sh` emits `BENCH sel4-opbench <op>=... units=cycles/op` and
  `benchmark.yml` prints an easyos/seL4 ratio table for every op.
  Fairness note (2026-12-29): both sides now use a dedicated untyped
  (easyos 4 MiB via `Untyped_Retype(OT_UNTYPED, 22)`; seL4 4 MiB via
  `vka_alloc_untyped(22)`) and the `untyped_revoke_child` loop carves the
  64 KiB child untyped once (untimed), so the measurement is endpoint retype
  from the child + child revoke, not the parent untyped's
  `resetUntypedCap` zeroing of a growing prefix (which dominated both sides
  when the parent was the 1 GiB boot untyped; seL4 raw samples jumped to
  ~2.3M cycles/iter for the same reason once the 1 MiB parent filled up).
- **easyos misc kernel operations (`MCBENCH misc`):** single-thread loops in
  the mcbench root task timing one operation per iteration with the same
  `lfence;rdtsc` / `rdtscp;lfence` sequence as the IPC rows (8 warmup + 64
  timed samples, mean cycles/op): `invoke_tcb_readregisters` (generic
  invocation decode), `create_{endpoint,notification,reply,tcb,frame,pagetable,cnode}`
  (Untyped_Retype + delete), `cnode_{mint,copy,delete}_delete`,
  `cnode_delete_nonfinal`, `delete_final_frame`, `untyped_revoke_child`,
  `vspace_empty_teardown`, `vspace_map64_teardown`, `page_map`, `sys_yield`,
  `nbwait_empty`. `run_bench.sh` writes a `BENCH easyos misc ...` line and both
  bench workflows report every key as an A/B or summary row. The seL4
  counterpart is `bench/sel4-opbench/` (see the seL4 opbench section above);
  `run_bench.sh` emits a `BENCH sel4-opbench` line and `benchmark.yml` prints
  the per-op easyos/seL4 ratio table.

## easyos vs seL4 opbench (same dev pod, UP kernel 1 vCPU vs seL4-MCS 1 core, median cycles/op)

Measured 2026-12-29 (round 3). easyos = median of 5 runs, seL4 = median of 2 runs.

| op | easyos | seL4 opbench | ratio easyos/seL4 |
|---|---|---|---|
| invoke_tcb_readregisters | 516 | 616 | 0.84x |
| create_endpoint | 1294 | 1425 | 0.91x |
| create_notification | 1318 | 1423 | 0.93x |
| create_reply | 1278 | 1428 | 0.89x |
| create_tcb | 2167 | 3293 | 0.66x |
| create_frame | 1437 | 2256 | 0.64x |
| create_pagetable | 1390 | 2225 | 0.62x |
| create_cnode | 1800 | 2231 | 0.81x |
| cnode_mint_delete | 1177 | 1312 | 0.90x |
| cnode_copy_delete | 911 | 1304 | 0.70x |
| cnode_delete_nonfinal | 1178 | 1315 | 0.90x |
| delete_final_frame | 1337 | 1361 | 0.98x |
| untyped_revoke_child | 1413 | 1448 | 0.98x |
| vspace_empty_teardown | 2210 | 2881 | 0.77x |
| vspace_map64_teardown | 9049 | 94144 | 0.10x |
| page_map | 882 | 1304 | 0.68x |
| sys_yield | 368 | 4849 | 0.08x |
| nbwait_empty | 280 | 608 | 0.46x |
| ntfn_send | 204 | 606 | 0.34x |

**All 19 ops are equal or faster than seL4 (0 slower).**

Changes behind these numbers (round 3, on top of `72a949b`):
- `cte_empty_with_final`: `empty_slot_and_finalise` computes isFinalCapability
  and empties the CTE with one table resolution (seL4 cteDelete on `cte_t *`).
- `lookup_slot_for_cnode_op`: fast path for a guard-0 root CNode at full depth
  (direct slot index, no guard/radix walk).
- `cte_has_children` / `cteRevoke`: single table resolution, inlined
  isFinalCapability + emptySlot for the revoked child; `reduce_zombie` skips
  empty CNode slots (seL4 does the same).
- `finalise_cap`: decodes the capability kind once and calls
  `destroy_frame_final` / `destroy_pagetable_final` (direct registry unregister,
  no generic probing).
- Frame/PageTable registries: open-addressing PFN/PA hash index (with
  tombstones) + tail-first scans, removing the linear scan over all boot frames
  on every retype/teardown (seL4 has no registry).
- Endpoint/Reply: no global registry (seL4 endpoint_t/reply_t model); the base
  address is the object, so create/teardown does no heap Vec push/scan.
- CNode registry: incremental used counter instead of rescanning the map.

Benchmark note: the `untyped_revoke_child` child untyped is carved from the
boot untyped (not the shared 4 MiB `ut`), so the shared untyped really has no
children and `resetUntypedCap` runs as on seL4.

## sel4bench other modules vs easyos (same dev pod, 2026-12-29)

| sel4bench module / metric | easyos | seL4-MCS (same host) | same caliber? |
|---|---|---|---|
| IPC seL4_Call (same vspace, `call_rt`) | 631-647 | 692 | YES (same wrapper + NOP subtraction) |
| IPC seL4_ReplyRecv (same vspace, `rr_rt`) | 629-639 | 587 | YES |
| IPC seL4_Call (different vspace) | 1045-1054 | 692 | YES (both switch CR3 with PCID) |
| IPC seL4_ReplyRecv (different vspace) | 1045-1055 | 589 | YES |
| Notification Send fastpath (`ntfn_send`) | 204 | 604 | YES (both `lfence;rdtsc`/`rdtscp`, NOP-subtracted; see `bench/sel4-opbench` opbench) |
| SysYield / seL4_Yield (no thread switch) | 368 | 4831 | NO (sel4bench `SEL4BENCH_READ_CCNT` = `cpuid;rdtsc;cpuid` ~7180 vs our `lfence;rdtsc` ~33) |
| SysNBWait / NBWait | 280 | 608 | NO (same timer-macro difference) |
| page map (1 page, `page_map` vs Mapping) | 882 | 1889 | NO (sel4bench page_mapping uses `SEL4BENCH_READ_CCNT` + phase-loop; easyos `page_map` is a single-op `lfence;rdtsc` loop) |
| page map/unmap 64 pages teardown | 9049 | 93800 | NO (same) |

Update (2026-12-30): the x86 syscall entry now inlines the fastpath dispatch
(`syscall_dispatch_entry` -> `fastpath_call`/`fastpath_reply_recv`/
`fastpath_signal` are `#[inline(always)]`, no out-of-line `fastpath_try`) and
`fastpath_reply_recv` resolves the endpoint and reply caps from one root-CNode
decode; median of 7 runs: call_rt 634, rr_rt 635 (was ~646), cross 1047.
Measurement of `fastpath_reply_recv` internally: pre-checks 49, checks 50,
post 63 cycles (~160), the rest is the hardware `syscall`/`sysretq` +
kernel entry frame save/restore shared by Call and ReplyRecv.

Notes: easyos is faster on Call, NBWait and page mapping (same-caliber
wrapper); the earlier "signal/yield much faster" claims were timer-caliber
artifacts, see the caveat in the Scheduler/Fault section below.
`seL4_ReplyRecv` is ~10% slower (the reply_recv fastpath does one extra
ReplyState validation + SC re-donation than seL4's inlined version).
Cross-vspace is ~50% slower (~+400 cycles/round-trip): both sides write CR3
with a PCID/NOFLUSH value on every switch, but seL4's "diff vspace" row
measures ~692 cycles (same as same-vspace) while the easyos cross row pays
~1000 cycles. The extra cost is still under investigation (likely a TLB
refill caused by the per-task PCID/global-mapping setup or the task-switch
path; the same-vspace Call/ReplyRecv and all 19 opbench ops are already at or
below seL4).
sel4bench Fault / Sched / Sync modules have no direct easyos root-task
counterpart yet (easyos ktest covers fault handling functionally).

## sel4bench Fault / Scheduler / Sync vs easyos mcbench (2026-12-30)

easyos has root-task counterparts in `ktest --cfg mcbench` (x86_64, UP,
single core, cycles/op). **Read the timer-caliber caveat first**: sel4bench's
x86 `SEL4BENCH_READ_CCNT` is `cpuid; rdtsc; cpuid` twice per sample, while
easyos mcbench's `ts_before/ts_after` is `lfence; rdtsc` / `rdtscp; lfence`.
Measured on this host: one sel4bench `READ_CCNT` costs ~7180 cycles, one
easyos read ~33 cycles. sel4bench subtracts a *different* overhead
(`measure_yield_overhead` = two consecutive `READ_CCNT`s = ~8200; the IPC
module subtracts a NOP-syscall sample of the same wrapper; the scheduler
module subtracts the minimum overhead, which leaves one wrapper on the
measured path), so the two columns are not the same measurement for the
`READ_CCNT`-based rows. Running the exact sel4bench methodology on easyos
(`READ_CCNT; SYS_YIELD; READ_CCNT` minus overhead) gives ~7563 cycles, i.e.
easyos is not 15x faster on yield - the 333 row is just the `lfence;rdtsc`
syscall measurement.

| sel4bench metric | easyos mcbench | seL4-MCS (same host) | same caliber? |
|---|---|---|---|
| Thread yield (`seL4_Yield`) | 333 | 5256 | NO (timer macro differs) |
| Signal to high prio thread | 1973 | 5194-5240 | NO (timer macro differs) |
| Signal to low prio thread | 955 | 824-848 | partially (both subtract an overhead; easyos uses a clean thread stamp) |
| Fault round trip (faulter -> handler -> reply) | 2295 | 7470 | NO (timer macro differs) |
| fault handler -> faulter (reply half) | 186 (`signal_high_prio2`) | 1308 | NO |
| faulter -> fault handler (send half) | ~2110 (`round_trip - reply`) | 6364 | NO |

The same-caliber rows are the IPC table (`seL4_Call` / `seL4_ReplyRecv`:
both sides time one round trip with their own wrapper and subtract the NOP
wrapper overhead of the same module) and the 19-op opbench (both sides use
`lfence;rdtsc` / `rdtscp;lfence` with the same NOP subtraction; seL4's opbench
was built with that instrumentation for this repo). In those rows easyos is
19/19 at or below seL4, Call ~7% faster and ReplyRecv ~8% slower.

Notes:
- The easyos sched numbers are two threads on one vCPU: `thread_yield` times
  `SysYield` with a single runnable thread; `signal_high_prio` times a
  Notification signal + wait round trip between the low and high threads;
  `signal_high_prio2` times only the high-prio thread's reply Notification
  signal; `signal_low_prio` follows sel4bench's scheduler module: the high-prio
  thread signals a Notification, the low-prio thread blocked in Wait on the
  second Notification wakes, stamps the cycle counter and acknowledges (so it
  measures the high-prio Notification signal fastpath + scheduler wakeup of a
  lower-priority thread).
- `fault round_trip` is SYS_CALL on a CPtr past the CNode radix (CapFault ->
  fault endpoint, handler receives and replies); the final iteration (which
  carries the monitor wake-up) is excluded.
- `signal to low prio thread` is ~13% slower (955 vs 824-848: the Notification
  fastpath signal wakeup of a lower-priority thread enqueues the waiter and
  returns to the sender; the difference is the per-syscall entry/restore cost
  plus the notification lock).
- sel4bench Sync (bin_sem / condition variable wait & broadcast) has no
  microkernel counterpart in easyos (userspace sync library); not compared.

Notes:
- The easyos sched numbers are two threads on one vCPU: `thread_yield` times
  `SysYield` with a single runnable thread; `signal_high_prio` times a
  Notification signal + wait round trip between the low and high threads;
  `signal_high_prio2` times only the high-prio thread's reply Notification
  signal; `signal_low_prio` follows sel4bench's scheduler module: the high-prio
  thread signals a Notification, the low-prio thread blocked in Wait on the
  second Notification wakes, stamps the cycle counter and acknowledges (so it
  measures the high-prio Notification signal fastpath + scheduler wakeup of a
  lower-priority thread).
- `fault round_trip` is SYS_CALL on a CPtr past the CNode radix (CapFault ->
  fault endpoint, handler receives and replies); the final iteration (which
  carries the monitor wake-up) is excluded.
- easyos is faster on yield, high-prio signal and fault round trip; `signal to
  low prio thread` is ~13% slower (955 vs 824-848: the Notification fastpath
  signal wakeup of a lower-priority thread enqueues the waiter and returns to
  the sender; the difference is the per-syscall entry/restore cost plus the
  notification lock).
- sel4bench Sync (bin_sem / condition variable wait & broadcast) has no
  microkernel counterpart in easyos (userspace sync library); not compared.

## aarch64 seL4 sel4bench vs easyos (QEMU TCG, 1 vCPU, 2026-12-30)

The seL4-MCS sel4bench image for `qemu-arm-virt` (aarch64, 1 vCPU, cortex-a53)
was built here with clang/lld (the seL4 `griddle --compiler=llvm` path is
broken because the toolchain file is chosen before `--compiler` is parsed; use
`cmake -G Ninja -DPLATFORM=qemu-arm-virt -DTRIPLE=aarch64-unknown-linux-gnu
-C projects/sel4bench/settings.cmake projects/sel4bench` with
`Sel4benchAllowSettingsOverride=ON`, `KernelFWholeProgram=OFF`,
`AllowUnstableOverhead=ON`, `AppIrqUserBench=OFF`, `AppOpBench=OFF` and
`-DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld -L$HOME/bin"`, plus a cross `libgcc.a`
in `$HOME/bin` and the `pyfdt`/`libarchive-c` Python modules). The `opbench`
app does not compile for aarch64 in this sel4bench revision (x86 asm
constraints and a missing MCS object constant), so the table covers IPC,
signal, scheduler, fault, sync and page-mapping. easyos was run in the same
QEMU TCG setup with an UP (`--cfg easyos_up`) aarch64 kernel so the mcbench
IPC/sched/fault rows run on the single core.

| sel4bench metric (median, TCG ticks) | seL4-MCS aarch64 | easyos aarch64 | ratio |
|---|---|---|---|
| IPC seL4_Call (same vspace) | 2213 | 1663 | 0.75x |
| IPC seL4_ReplyRecv (same vspace) | 2274 | 1684 | 0.74x |
| IPC seL4_Call (diff vspace) | 8678 | 4157 | 0.48x |
| IPC seL4_ReplyRecv (diff vspace) | 9063 | 4157 | 0.46x |
| IPC seL4_Call (diff vspace, 10 words) | 13190 | n/a | |
| IPC seL4_Send (diff vspace) | 12410 | n/a | |
| Thread yield | 2460 | 939 | 0.38x |
| Signal overhead (NOP-signal, not the same metric) | 157 | 682 (real Send) | n/a |
| Signal to high prio thread | 2541 | 4473 | 1.76x |
| Signal to low prio thread | 1930 | 2158 | 1.12x |
| Fault round trip | 5468 | 5067 | 0.93x |
| Sync: Broadcast time | 5953 | n/a (userspace) | |
| Sync: Producer to consumer | 5772 | n/a | |
| Sync: Consumer to producer | 5794 | n/a | |
| Page mapping (1 page) | 4647 | 1394 | 0.30x |
| Page mapping (512 pages) | 1063271 | n/a | |
| Page mapping (2048 pages) | 4250442 | n/a | |

easyos aarch64 values are after the TTBR0 lazy-load fix (`return_to_user_core`
only rewrites TTBR0 + `tlbi vmalle1` when the address space changes, seL4
`setVMRoot` semantics; same for riscv64 `satp`/`sfence.vma`): before the fix
Call/ReplyRecv were 3084/3094, cross 3172, fault 25739, page map 2945.

Notes / caveats:
- QEMU TCG is a software CPU: absolute ticks are much larger than KVM and
  include translation overhead that is not proportional to guest instructions.
  The x86_64 KVM tables above remain the primary performance comparison.
- After the TTBR0 lazy-load fix, easyos aarch64 is faster than seL4 aarch64
  on same-vspace Call/ReplyRecv (1663/1684 vs 2213/2274), cross-vspace
  (4157 vs 8678/9063), thread yield (939 vs 2460), fault round trip (5067 vs
  5468) and single-page mapping (1394 vs 4647). Remaining TCG gaps: signal
  to high/low prio thread (4473/2158 vs 2541/1930) - the Notification
  fastpath wakeup path; sel4bench's "Signal overhead" is a NOP-signal
  (measurement wrapper) and is not comparable to easyos's real `SysSend`.
- easyos `ntfn-signal` (1470) vs seL4 `Signal overhead` (157) is not the same
  metric: sel4bench's `Signal overhead` is the NOP-signal measurement (a
  `DO_NOP_SIGNAL` with the syscall replaced by a 2-byte nop) used to subtract
  user-space wrapper cost, whereas easyos `ntfn-signal` is a real `SysSend` on
  a notification. The real sel4bench signal rows are `Signal to high prio
  thread` (2541 vs 10569) and `Signal to low prio thread` (1930 vs 5270), where
  easyos is 2.7-4.2x slower in TCG (different trap/entry cost and scheduling
  path on aarch64; x86_64 KVM numbers are the reverse: easyos faster).
- seL4 `Sync` is a userspace library benchmark (bin_sem/condition variable
  implemented on seL4 notifications/endpoints in libsel4utils); easyos has no
  microkernel counterpart (its sync primitives live in easyrt), so no ratio.
- seL4 aarch64 numbers are from one QEMU TCG run; repeat-run variance on TCG
  is high (see the raw JSON in `bench/sel4-aarch64-2026-12-30.json`).

## Cross-architecture opbench coverage (2026-12-30)

`ktest --cfg mcbench` now runs the 19-op `MCBENCH misc` loop on aarch64 and
riscv64 as well (`ktest/src/tests/mcbench.rs`; only the x86-tuned IPC/SMP
sections are x86_64-only). Two boot fixes were needed so user/kernel code can
read the arch counter:

- aarch64: `CNTHCTL_EL2 = 3` (EL1PCTEN/EL1PCEN) and `CNTKCTL_EL1 = 3`
  (EL0PCTEN/EL0VCTEN) in `src/arch/aarch64/entry.rs` (the kernel runs at EL2
  with VHE under QEMU `virt,secure=on`; without these, `mrs cntvct_el0` in the
  root task traps).
- riscv64: `mcounteren = 7` / `scounteren = 7` in `src/arch/riscv64/entry.rs`
  (M-mode boot; without these, `rdtime` in U-mode traps).

Measured under QEMU TCG (1 vCPU, arch counter ticks per op, median of 1 run —
not comparable to the x86_64 KVM cycle numbers in the table above):

| op | aarch64 | riscv64 |
|---|---|---|
| invoke_tcb_readregisters | 1253 | 59 |
| create_endpoint | 3607 | 146 |
| create_notification | 3729 | 158 |
| create_reply | 3664 | 146 |
| create_tcb | 4950 | 172 |
| create_frame | 4464 | 161 |
| create_pagetable | 4228 | 160 |
| create_cnode | 4728 | 180 |
| cnode_mint_delete | 3413 | 160 |
| cnode_copy_delete | 2765 | 132 |
| cnode_delete_nonfinal | 3398 | 158 |
| delete_final_frame | 3965 | 160 |
| untyped_revoke_child | 4226 | 176 |
| vspace_empty_teardown | 6532 | 213 |
| vspace_map64_teardown | 2607 | 81 |
| page_map | 1394 | 58 |
| sys_yield | 1035 | 55 |
| nbwait_empty | 873 | 48 |

Notes (values after the aarch64/riscv64 TTBR0/satp lazy-load fix, which cut
the aarch64 numbers ~40% and riscv64 ~60% vs the first run): aarch64
`invoke_tcb_readregisters` / `untyped_revoke_child` / `vspace_empty_teardown`
are the TCG EL2 trap/exception entry cost (not a counterpart on the x86_64
table); riscv64 TCG values are uniformly small.
There is no seL4-MCS aarch64/riscv64 opbench image in this repo yet (the seL4
sel4bench image here is x86_64 only), so these rows demonstrate functional and
timing parity of the easyos opbench across architectures rather than a
seL4-ratio claim.

## Latest GitHub Actions KVM run (2026-12-29, run 52508113662, after `c8fe0d6`)

All numbers produced in one CI job on `ubuntu-26.04` (4 vCPU, KVM, pinning
`0,1,2,3`, 3 rounds; single-core easyos with the UP kernel, pairs with the
SMP kernel):

| layer | metric | result |
|---|---|---|
| seL4 single-core (MCS) | `seL4_Call` / `seL4_ReplyRecv` | 691 / 634 cycles/op |
| easyos single-core (UP kernel) | `call_rt` / `rr_rt` (same caliber) | 578 / 579 cycles/op |
| easyos mcbench | 1 / 2 / 3 pinned pairs | 1024 / 1057 / 1113 cycles/op |
| seL4-SMP4 | 1 / 2 / 3 pinned pairs | 2415 / 3086 / 5856 cycles/op |

easyos single-core is faster than seL4-MCS (578/579 vs 691/634 cycles/op, ~16%
fewer cycles on Call and ~9% on ReplyRecv); at 3 concurrent pairs easyos is
**5.26x** the throughput of seL4-SMP. Same-runner interleaved A/B (run
52508095290, base `8c4d1b5` vs cand `c8fe0d6`, 5 rounds): `cross_call_rt` 966
-> 833 (+13.8%), `cross_rr_rt` 967 -> 834 (+13.8%), `ntfn_send` 314 -> 166
(+47.1%), `call_rt` 507 -> 501 (+1.2%), `rr_rt` 507 -> 502 (+1.0%); pairs
within noise (1137/1152/1196 -> 1106/1169/1329).

## Previous GitHub Actions KVM run (2026-12-28, run 52320653384, after `c186b5de`)

All numbers produced in one CI job on `ubuntu-26.04` (4 vCPU, KVM, pinning
`0,1,2,3`, 3 rounds). The single-core easyos row is measured with the UP kernel
(`EASYOS_UP=1 ./build.sh`, `-smp 1`), matching seL4-MCS's UP configuration; the
1/2/3-pair row uses the SMP kernel (`-smp 4`).

| layer | metric | result |
|---|---|---|
| native Linux | Call+ReplyRecv round-trip | 17074 ns/op |
| native Linux | eventfd signal+wait | 959 ns/op |
| easyrt base-linux | Call+ReplyRecv round-trip | 17282 ns/op |
| easyrt base-linux | eventfd signal+wait | 986 ns/op |
| seL4 single-core (MCS) | `seL4_Call` / `seL4_ReplyRecv` | 590 / 566 cycles/op |
| easyos single-core (UP kernel) | `call_rt` / `rr_rt` (same caliber) | 406 / 406 cycles/op |
| easyos mcbench | 1 / 2 / 3 pinned pairs | 709 / 800 / 854 cycles/op |
| seL4-SMP4 | 1 / 2 / 3 pinned pairs | 2115 / 2972 / 4947 cycles/op |

easyos single-core is now **faster than seL4-MCS** (406/406 vs 590/566 cycles/op,
~31% fewer cycles); at 3 concurrent pairs easyos is **5.79x** the throughput of
seL4-SMP. Same-runner interleaved A/B (run 52319503267, base `87788350` SMP vs
cand `c186b5de` UP, 5 rounds): `call_rt` 633 -> 438 (+30.8%), `rr_rt` 643 -> 450
(+30.0%), `pairs1` 871 -> 917 (-5.3%), `pairs2` 966 -> 959 (+0.7%), `pairs3` 1025
-> 1001 (+2.3%). The pairs1 delta is the UP run being measured with `-smp 1`
where the baseline ran `-smp 2` (single pair on AP core 1); the full benchmark
above measures pairs with the SMP kernel on both sides.

## Latest GitHub Actions KVM run (2026-12-28, run 52246385020, after `a2d5363f`)

All numbers produced in one CI job on `ubuntu-26.04` (4 vCPU, KVM, pinning
`0,1,2,3`, 3 rounds):

| layer | metric | result |
|---|---|---|
| native Linux | Call+ReplyRecv round-trip | 22266 ns/op |
| native Linux | eventfd signal+wait | 766 ns/op |
| easyrt base-linux | Call+ReplyRecv round-trip | 22048 ns/op |
| easyrt base-linux | eventfd signal+wait | 811 ns/op |
| seL4 single-core (non-MCS) | `seL4_Call` / `seL4_ReplyRecv` | 628 / 583 cycles/op |
| seL4 single-core (MCS) | `seL4_Call` / `seL4_ReplyRecv` | 625 / 620 cycles/op |
| easyos single-core | `call_rt` / `rr_rt` (same caliber) | 630 / 628 cycles/op |
| easyos mcbench | 1 / 2 / 3 pinned pairs | 678 / 785 / 878 cycles/op |
| seL4-SMP4 | 1 / 2 / 3 pinned pairs | 2493 / 3848 / 6175 cycles/op |

easyos is now at single-core parity with seL4-MCS (630/628 vs 625/620 cycles/op
on the same runner; the previous run before the inline FPU toggle was 672/667 vs
617/599). Same-runner interleaved A/B (run 52242454578, base `4cb6f2d5` vs cand
`a2d5363f`, 5 rounds, alternating order): `call_rt` 1266 → 1098 (+13.3%), `rr_rt`
1275 → 1126 (+11.7%), `pairs=1` 1565 → 1455 (+7.0%). 3-pair throughput is 7.03x
seL4-SMP.

## Earlier GitHub Actions KVM run (2026-12-28, run 52234440946)

All numbers below were produced in one CI job on `ubuntu-26.04` (4 vCPU,
`/dev/kvm`, same runner and pinning `BENCH_CPUS=0,1,2,3`, 3 rounds):

| layer | metric | result |
|---|---|---|
| native Linux | Call+ReplyRecv round-trip | 21327 ns/op |
| native Linux | eventfd signal+wait | 761 ns/op |
| easyrt base-linux | Call+ReplyRecv round-trip | 22317 ns/op |
| easyrt base-linux | eventfd signal+wait | 806 ns/op |
| seL4 single-core (non-MCS) | `seL4_Call` / `seL4_ReplyRecv` (same-vspace) | 611 / 544 cycles/op |
| seL4 single-core (MCS) | `seL4_Call` / `seL4_ReplyRecv` (same-vspace) | 617 / 599 cycles/op |
| easyos single-core | `call_rt` / `rr_rt` (same caliber) | 672 / 667 cycles/op |
| easyos mcbench | 1 / 2 / 3 pinned pairs | 797 / 821 / 886 cycles/op |
| seL4-SMP4 | 1 / 2 / 3 pinned pairs | 2491 / 3826 / 6137 cycles/op |

Single-core same-caliber gap vs seL4-MCS is ~9% on Call and ~11% on
ReplyRecv on this CI runner; at 3 concurrent pairs easyos is **6.93x** the
throughput of seL4-SMP. The `benchmark-kvm` artifact of the run carries the
full `bench.log` and `bench-summary.md`.

## Historical measured example (dev pod, 2026-12-26, `-c 0,2,4,6`)

After the lazy-FPU / cached-CR3 / lock-free-VSpace-metadata / per-core-reply-lock
changes (`88fa1e8a`) and the seL4-style fastpath (`f5e777f4`):

| layer | metric | result |
|---|---|---|
| native Linux | Call+ReplyRecv round-trip | ~10.4 us/op |
| native Linux | eventfd signal+wait | ~425-460 ns/op |
| easyrt base-linux | Call+ReplyRecv round-trip | ~10.2 us/op |
| easyrt base-linux | eventfd signal+wait | ~445-460 ns/op |
| seL4 single-core (sel4bench, non-MCS) | `seL4_Call` / `seL4_ReplyRecv` | 691 / 575 cycles |
| seL4 single-core (sel4bench, **MCS**) | `seL4_Call` / `seL4_ReplyRecv` | 692 / 588 cycles |
| seL4-SMP4 | per-pair, 1 / 2 / 3 pairs | ~2436 / ~3016 / ~5539 cycles/op |
| easyos mcbench | per-pair, 1 / 2 / 3 pairs | ~707 / ~894 / ~1065 cycles/op |

Later same-window run (2026-12-27, after FPU in-place switch + fastpath SC
donation, `e626a4c3`): easyos median 1/2/3 pairs = 707 / 894 / 1065
cycles/op vs seL4-SMP4 2755 / 3154 / 5539 (5.2x throughput at 3 pairs);
seL4 single-core 691/575 (non-MCS), 692/588 (MCS).

Final same-window run (2026-12-27, after the fastpath trims `af864f4d`..
`a8895a16`, pinned to idle cores `126,121,115,113` on the 128-core host; the
default `0,2,4,6` set was contended with loadavg ~24): easyos pairs=1 median
**713** (min 690) cycles/op vs seL4-MCS Call **695** / ReplyRecv **596**.
All three numbers are the same caliber: a *complete* blocking syscall round
trip. sel4bench's `seL4_Call` times the client's `Call` from entry to return
(blocking until the server replies); `seL4_ReplyRecv` times the server's
`ReplyRecv` from entry to return (blocking until the next Call arrives).
Their sum is NOT a round trip; each is a full round trip from one side.
easyos `pairs=1` is the same client Call loop.

**Cross-VSpace (same-vspace=False) fix (2026-12-29, kernel `perf-xvspace`):**
the CR3 switch was moved inline into `fastpath_restore` (seL4
`switchToThread_fp`), the VSpace PCID is read from the cached Task instead
of the root page, the TLB bitmap is a plain set on switch-in only (no
switch-out clear, no locked RMW once the bit is set), and `cur_cr3` is a
single per-core word. UP kernel, pinned `0,2,4,6`, 4 runs: same-VSpace
call_rt `648..658` / rr_rt `648..656`; cross-VSpace call_rt `1017..1021` /
rr_rt `1016..1022` cycles/op (was `1164..1279` / `1165..1280`; -~150
cycles, all that remains is the `mov cr3` + TLB refill cost of a real
address-space switch).

The same-caliber per-syscall measurement is also printed by mcbench as
`MCBENCH sel4bench call_rt=... rr_rt=... call_half=... rr_half=...`
(client Call start..end and server ReplyRecv start..end, 16 warmup + 16
timed samples with the sel4bench cpuid/rdtsc/rdtscp sequence and overhead
subtraction). Measured on idle cores `66,19,71,65` (2026-12-28, loadavg
~22): easyos `call_rt=806 rr_rt=804` vs seL4-MCS `seL4_Call=692`,
`seL4_ReplyRecv=592` — i.e. easyos is ~14% slower per blocking syscall than
seL4-MCS at the same caliber; the tight-loop `pairs=1` average (~713)
benefits from back-to-back calls in the same cache/branch state. 3-pair
multi-core throughput remains ~5x seL4-SMP4.

Base-linux matches native Linux within a few percent (the cost is the Linux
socket/eventfd transport itself). easyos improved from ~16k/22k/66k cycles/op
(1/2/3 pairs) before these changes to ~4k after the seL4 fastpath and now
~1.5k-3.0k with the direct x86_64 syscall entry (user registers stored
straight into the current task's TrapFrame via `gs:[24]`) plus the `sysretq`
return fastpath (frame.error == -1 marker, canonical RIP/TF/CS/SS check) and
lazy FPU CR0.TS tracking, which is faster than seL4-SMP4 at every pair count
(median ~1.9-2.5x at 3 pairs). The mcbench
topology matches sel4bench's IPC params (client FPU enabled, server TCB
`fpuDisabled`); the server is passive (its SC is unbound after it blocks in
Wait, like sel4bench `api_sc_unbind_object`), so each Call donates the
client's SC and links it to the reply object (seL4 `reply_push` /
`replySC` semantics). The remaining single-pair gap vs seL4 single-core (~690/580
cycles) is mostly easyos's generic trap return path (iretq + full GPR reload,
scheduler bookkeeping) versus seL4's hand-written assembly fastpath; the
fastpath hit rate is ~99.8% (20000/20000 Call and ReplyRecv per pair in a
20k-op round). The earlier README numbers (~1450 -> ~2440) came from the removed
in-kernel C benchmark (`testprog/mcbench.c`, deleted in `88e9b8e1`) and are not
reproducible. Multi-core numbers on a shared host are noisy (co-scheduled pods,
SMT/NUMA placement); use the median of several rounds and pin qemu.

## Kernel prerequisite (x86_64 SMP)

AP cores must enable their local APIC and publish their APIC id in
`APIC_OF_CORE` before entering the scheduler loop; otherwise the AP timer never
fires, `hlt` in the idle loop is never woken, and cross-core IPIs (reschedule /
TLB shootdown) are dropped. `enable_lapic_ap` in `src/arch/x86_64/smp.rs` does
this at AP bring-up, and `ap_sched_init` sets `AP_READY_ANY`.
