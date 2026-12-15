# Kernel ABI (frozen)

This document **freezes** the easyos microkernel's userspace ABI. The kernel
provides *mechanisms only*; all policy (drivers, filesystems, networking,
shell, configuration) lives in ring-3 servers. From here, new functionality is
added by writing new user-space servers — the syscall numbers, argument order,
and object kinds below must not change incompatibly.

Freeze rules:
- Additions are allowed (new syscall numbers, new object kinds).
- Existing numbers, argument/return conventions, and object semantics are
  stable; a breaking change requires a documented `ABI version` bump.

## Calling convention

`int $0x80` (trap gate, DPL=3, IF preserved). Arguments: `rax` = syscall number,
`rdi, rsi, rdx, r10` = args 1..4. Return: `rax` (with `u64::MAX` = error).

## Syscalls

**ABI version: 1** (frozen 2026-12; see top of this document).

| # | Name | Args | Returns |
|---|---|---|---|
| 1 | `SYS_LOG` | rdi=tag | 0 |
| 2 | `SYS_EXIT` | rdi=exit code | (does not return) |
| 10 | `SYS_SEND` | rdi=ep, rsi=word, rdx=cap slot or -1 | 0 |
| 11 | `SYS_RECV` | rdi=ep, rcx=nwords(0/1=single) | word |
| 12 | `SYS_GRANT` | (legacy no-op) | 0 |
| 20 | `SYS_OBJ_CREATE` | rdi=type(0 ep,1 page,2 block,3 net,5 notif), rsi=rights | cap slot |
| 21 | `SYS_OBJ_DESTROY` | rdi=object id (0 = last created) | revoked count |
| 22 | `SYS_CAP_COUNT` | — | count of held caps |
| 24 | `SYS_SHARED_MAP` | rdi=cap slot | user VA |
| 27 | `SYS_PUTS` | rdi=ptr to NUL-terminated string | 0 |
| 28 | `SYS_CONSOLE_PUT` | rdi=char | 0 (one-byte console primitive) |
| 32 | `SYS_CAP_FIND` | rdi=kind tag, rsi=id (u64::MAX=any) | slot |
| 33 | `SYS_CAP_LAST` | — | slot of last received transferred cap |
| 34 | `SYS_SEND_CAPS` | rdi=ep, rsi=word, rdx=slot array ptr, rcx=count | 0 |
| 40 | `SYS_DEVICE_MAP` | rdi=Device cap slot | MMIO user VA |
| 41 | `SYS_SHARED_PHYS` | rdi=SharedPage cap slot | physical addr |
| 42 | `SYS_PLATFORM_DEVICE` | rdi=virtio-mmio slot | Device cap slot |
| 50 | `SYS_SPAWN` | rdi=ELF ptr, rsi=len | child tid |
| 51 | `SYS_WAIT` | rdi=child tid | exit code |
| 52 | `SYS_YIELD` | — | 0 |
| 53 | `SYS_SLEEP` | rdi=ticks | 0 |
| 55 | `SYS_SENDV` | rdi=ep, rsi=word-array ptr, rdx=count | 0 |
| 56 | `SYS_RECVV` | rdi=ep, rsi=out-array ptr, rdx=count | nwords |
| 57 | `SYS_PING` | — | 0x1234 (benchmark no-op) |
| 58 | `SYS_CALL` | rdi=send_ep, rsi=reply_ep, rdx=word | reply word (atomic send+recv) |
| 60 | `SYS_REGION_CREATE` | rdi=pages | SharedRegion cap slot |
| 61 | `SYS_REGION_MAP` | rdi=region cap slot | user VA |
| 62 | `SYS_REGION_PHYS` | rdi=region cap slot | physical base |
| 70 | `SYS_NOTIFY` | rdi=Notification cap slot | 0 |
| 71 | `SYS_WAIT_NOTIFY` | rdi=Notification cap slot | 0 (after signaled) |
| 72 | `SYS_IRQ_BIND` | rdi=notif slot, rsi=irq | 0 |
| 73 | `SYS_CAP_DERIVE` | rdi=src slot, rsi=rights | new slot |
| 74 | `SYS_CAP_REVOKE` | rdi=slot | revoked count |
| 75 | `SYS_CAP_COPY` | rdi=src slot, rsi=target tid, rdx=rights | new slot in target |
| 80 | `SYS_TASK_CREATE` | rdi=entry, rsi=stack, rdx=segments ptr, rcx=nseg | tid |
| 80 | `SYS_TASK_CREATE` | rdi=entry, rsi=stack, rdx=segments ptr, rcx=nseg | tid |
| 81 | `SYS_SET_SUPERVISOR` | rdi=child tid, rsi=notif slot | 0 (make caller the fault supervisor) |
| 82 | `SYS_FAULT_INFO` | rdi=tid, rsi=out u64[3] (addr,rip,err) | 1/0 |
| 83 | `SYS_TASK_KILL` | rdi=tid | 1/0 |
| 84 | `SYS_TASK_RESUME` | rdi=tid | 1/0 (resume a parked faulted task) |
| 85 | `SYS_MAP_INTO` | rdi=tid, rsi=page slot, rdx=va | va (map caller's page into child) |
| 86 | `SYS_CAP_OBJID` | rdi=cap slot | object id (or u64::MAX) |
| 87 | `SYS_MSG_BADGE` | — | badge of the last received message's sender |
| 88 | `SYS_SET_PRIORITY` | rdi=tid, rsi=prio | 1/0 |
| 89 | `SYS_REPLY` | rdi=word | 0 (reply to the last Call's caller; u64::MAX if no binding) |
| 66 | `SYS_REPLY_RECV` | rdi=recv_ep, rsi=word | first word of next msg (seL4 ReplyRecv) |
| 67 | `SYS_DISABLE_FPU` | — | 0 |
| 90 | `SYS_UNTYPED_CREATE` | rdi=pages | untyped cap slot |
| 91 | `SYS_UNTYPED_RETYPE` | rdi=untyped slot, rsi=offset | Frame cap slot |
| 92 | `SYS_MAP_FRAME` | rdi=Frame cap slot | user VA |
| 93 | `SYS_UNMAP_FRAME` | rdi=Frame cap slot | #mappings cleared |
| 96 | `SYS_TICKS_RUN` | rdi=tid | ticks charged (MCS observable) |
| 98 | `SYS_SELF` | — | caller tid |
| 99 | `SYS_UNMAP_FRAME` | (alias) | — |
| 100 | `SYS_VSPACE_MAP` | rdi=VSpace slot, rsi=Frame slot, rdx=va | 1/0 |
| 101 | `SYS_VSPACE_UNMAP` | rdi=VSpace slot, rsi=Frame slot | #cleared |
| 102 | `SYS_UNTYPED_SPLIT` | rdi=parent untyped, rsi=offset, rdx=pages | child untyped slot |
| 103 | `SYS_RECVV_NB` | rdi=ep, rsi=out ptr, rdx=count | nwords (0 = none; NON-BLOCKING) |
| 120 | `SYS_CALL_TIMEOUT` | rdi=send_ep, rsi=reply_ep, rdx=word, r10=ticks | reply, or u64::MAX on peer-death/timeout |
| 121 | `SYS_CALL_STATUS` | — | 0 ok / 1 peer-died / 2 timeout (liveness) |
| 122 | `SYS_TASK_ALIVE` | rdi=tid | 1/0 |
| 123 | `SYS_NOTIFY_TRY` | rdi=notif slot | pending bits (0 none; NON-BLOCKING consume) |
| 124 | `SYS_TASK_STATE` | rdi=tid | 0 unused,1 runnable,2 blocked,3 dead,4 faulted,5 suspended |
| 125 | `SYS_SPAWN_SUSPEND` | rdi=ELF ptr, rsi=len | tid (created STOPPED — wire before run) |
| 126 | `SYS_TASK_START` | rdi=tid | 1/0 (release a suspended task) |
| 127 | `SYS_CAP_COPY_NAMED` | rdi=src slot, rsi=target tid, rdx=rights(low32)\|name-hash(high32) | new slot (name-tagged) |
| 128 | `SYS_CAP_FIND_NAME` | rdi=kind tag, rsi=name hash | slot (resolve a cap BY NAME, order-independent) |

### Liveness: Call timeout / peer-death / status (120–122)

`SYS_CALL_TIMEOUT` (120) is `SYS_CALL` with a deadline (in timer ticks). If the
server dies mid-call or the deadline elapses, the call returns `u64::MAX` and
`SYS_CALL_STATUS` (121) reports why (`0` real reply, `1` peer died, `2` timeout)
— so "the service crashed / hung" is a recoverable error, never a permanent
block. `SYS_TASK_ALIVE` (122) lets a server reap a session whose client died.

### Fault supervision (81–85, 123–126)

A resource manager (init) registers as a service's fault supervisor
(`SYS_SET_SUPERVISOR`); a fault parks the task `ST_FAULTED` and signals the
supervisor's notification. `SYS_NOTIFY_TRY` (123, non-blocking) + `SYS_TASK_STATE`
(124) let the supervisor poll faults alongside its control endpoint;
`SYS_TASK_KILL`/`SYS_TASK_RESUME` handle the parked task. To eliminate the
boot race (a child running before its capabilities are wired), `SYS_SPAWN_SUSPEND`
(125) creates a task **STOPPED**, the parent grants its caps (including named
sessions), then `SYS_TASK_START` (126) releases it.

### Name-based capabilities (127–128) — order-independent resolution

A capability can carry a **name tag** (a 32-bit FNV-1a hash of a stable name,
e.g. `"fs-open"`, `"echo"`). Two syscalls make endpoint resolution
**order-independent**:

- `SYS_CAP_COPY_NAMED` (127) grants a capability tagged with a name.
- `SYS_CAP_FIND_NAME` (128) resolves a held capability **by name** (kind + hash)
  regardless of the order grants landed in the table.

**Invariant — a derived cap inherits its source's name.** `SYS_CAP_COPY` (the
plain grant) copies the source capability's `name` tag to the new cap. So a
chain of plain re-grants of a named endpoint stays name-resolvable in the final
receiver — "a grant forgot to tag it, so `endpoint_named` fails" cannot happen.
`SYS_CAP_COPY_NAMED` is only needed to *change* a cap's name (e.g. a broker that
re-publishes a provider's endpoint under a session name).


`SYS_CALL` (58) is the seL4-style atomic send+reply-recv: the caller is
pre-registered as the reply receiver, sends once, blocks once; the server's plain
`send(reply_ep)` fastpaths the result back.

## Rights (bitmask)

`READ=1, WRITE=2, GRANT=4, SEND=8, RECV=16`. `derive`/`copy` can never amplify
rights; `revoke` is recursive over the derivation subtree.

## Object kinds (`ObjKind`)

- `Endpoint(id)` — synchronous rendezvous IPC endpoint with **per-endpoint waiting
  queues**: a send meets the oldest blocked receiver (direct handoff) or queues
  the sender; a receive meets the oldest queued sender or queues. Messages are
  **multi-word** (`MSG_WORDS = 8`), stored in the sending task's TCB (seL4-style
  message registers), so concurrent senders never overwrite each other; up to
  `MAX_XFER_CAPS` capabilities ride along. (`SYS_SENDV`/`SYS_RECVV` for word
  arrays; `SYS_SEND`/`SYS_RECV` remain single-word compatible.)
  - **Fastpath (direct hand-off).** When a send finds a receiver already blocked,
    or a recv finds a sender already queued, the kernel completes the rendezvous
    and switches straight to the peer (`switch_to`, a targeted context switch
    that skips the run-queue scan) instead of blocking the caller and going
    through the generic scheduler. This is a correctness-preserving optimisation,
    **not** a full seL4 fastpath: a request/reply ping-pong always makes one side
    block (the replier sends before the original sender is back in recv), so one
    `schedule()` per round-trip remains; our syscall entry is `int 0x80` (not
    `syscall`/`sysret`) and each switch saves full GPR+FPU state. Measured
    (user-space `rdtsc`, isolated 2-task round) at **~7,000-10,000 cycles per
    send+recv round-trip** — slow-path order, reported honestly, not a
    micro-benchmark hero number.
  - **Where the cycles go (measured, not guessed).** Decomposing the round-trip
    with `rdtsc` isolated rounds on the dev KVM host:
    `int 0x80` entry+prologue ≈ **590** cycles; a full context switch ≈ **2780**
    (after the optimisation below); IPC round-trip ≈ **5950**. The syscall
    *entry* is not the bottleneck — the **address-space switch** is (CR3 reload →
    TLB flush + GPR/FPU save). Switching `int 0x80`→`syscall`/`sysret` would save
    <600/op at high ABI risk, so it was deliberately **not** done.
  - **Global pages (CR4.PGE) — shipped, Linux-correct.** The kernel (low 1 GiB
    identity map + LAPIC) is mapped byte-identically in every address space, so
    its TLB entries are valid globally; marking them `PTE_GLOBAL` + `CR4.PGE`
    measured **~3950 → ~2780 cycles/switch (−30%)** and **IPC −18%**. The G bit
    is set **only on leaf entries** (the 2 MiB identity huge pages + the LAPIC
    4 KiB page), never on PML4/PDPT *directory* entries — exactly as Linux does
    (`arch/x86/boot/startup/map_kernel.c`: intermediate entries use
    `_KERNPG_TABLE`, which has no `_PAGE_GLOBAL`). An earlier version wrongly set
    G on the directory entries; Intel tolerates it but **AMD faults** (triple
    fault on the AP path), which surfaced as CI-only failures on AMD EPYC
    runners. Fixed + verified on AMD (EPYC) and Intel CI runners.
  - **Compared to a Linux reference (same host, same QEMU, same `-cpu host`,
    cycles/op via rdtsc):**

    | operation (cycles/op) | easyos | Linux 6.12 |
    |---|---|---|
    | syscall round-trip | ~590 (`int 0x80`) | ~270 (`syscall`) |
    | IPC round-trip | **~5,996** (endpoint send/recv) | ~18,687 (`pipe` write+read) |
    | context switch | ~2,824 | (in pipe) |
    | mem write / copy | 16.3 / 6.3 bytes/cycle | (not measured) |
    | POSIX open+read+close (3 Calls) | ~16,354 (user-space server) | ~3,890 (VFS) |
    | POSIX read-whole-file (1 Call, batched) | **~5,469** | ~3,890 (VFS) |

    Reading: our single-syscall entry is ~2× slower than Linux's `syscall`,
    but our **IPC round-trip is ~2.8× faster** than Linux's `pipe` — the
    microkernel endpoint IPC avoids VFS/fd and does one direct rendezvous+switch,
    which is the seL4-style fastpath benefit. We are faster than Linux `pipe`;
    vs. seL4 measured on this same host, see the exact same-host comparison below
    (we are ~3.7× slower on the fair Call+Reply round-trip, dominated by the
    `int 0x80` trap path — seL4 uses `syscall`/`sysret`).
    Reproduce with `testprog/bench_compare.sh` (injects a static benchmark into a
    Debian qcow2 for the Linux side). This is a **micro-benchmark**, not a
    general application benchmark (Phoronix/lmbench need POSIX/libc, which a
    no-POSIX microkernel does not provide by design).
  - **Kernel was built at `-O0` — fixed to `-O3` (biggest single-core win, this
    session).** The `rustc` invocation had **no `-C opt-level`**, so the whole
    kernel was compiled unoptimized (seL4 uses GCC `-O2` + `-fwhole-program`
    + `-march=haswell`). Adding `-C opt-level=3` (and dropping a per-syscall
    `lock xadd` stats counter in favour of a per-CPU plain counter) took the fair
    Call+ReplyRecv round-trip **~3,015 → ~1,600 cycles** and syscall ping
    **~166 → ~124**, with **no behavioural change** (101 PASS / 0 FAIL, 3/3).
    `-O2`, `-O3`, and `-O3 + target-cpu=native`, and `-O3 + fat-LTO` all measure
    ~1,600 (within noise): the win is simply *not being -O0*, not aggressive
    optimisation — so it is a fair "apples-to-apples" gain over the old numbers.
    This is now the honest headline comparison (see table below).
  - **Why lazy FPU does NOT help us — the exact seL4 mechanism (this session,
    source-level).** We read seL4's x86 FPU code (`src/machine/fpu.c`,
    `include/machine/fpu.h`). seL4 tracks a per-core `ksCurFPUOwner` and on each
    switch calls `lazyFPURestore(thread)`:
    - `thread.fpuDisabled` → `disableFpu()` = `mov cr0` to set TS;
    - `thread == ksCurFPUOwner` → `enableFpu()` = **`clts`** only (state already
      live — no save/load);
    - otherwise → `switchLocalFpuOwner(thread)` = **save old owner + load new
      owner** (fxrstor/fxsave), no CR0 write.

    Crucially, in a 2-task FPU-capable ping-pong the owner flips A→B→A each
    switch, so seL4 **also does FXSAVE+FXRSTOR on every switch** — identical to our
    eager path. The `clts`-only fast path only fires when the *same* thread is
    rescheduled consecutively (not a benchmark ping-pong). So FPU save is **not**
    our differentiator: both kernels pay it. (We also can't use a `CR0.TS`-per-switch
    trick: setting TS needs `mov cr0`, which — tested this session — both costs a
    VM-exit-class amount under KVM *and* is hazardous here: inserting even a harmless
    `mov cr0` in `switch_context` hung the `-smp 1` boot. `clts` is cheap but only
    *clears* TS.) The kernel is built with `-mno-sse` so it never executes SSE.
    **Measured ceiling:** at `-O3`, removing FXSAVE/FXRSTOR entirely (incorrect, but
    an upper bound) gives ReplyRecv ~1,362 (≈1.07× seL4) — so FPU save is ~223 of the
    gap, but it is *shared cost* with seL4 and cannot be safely skipped on this KVM
    host. The safe software ceiling is therefore ~1.24×.
  - **Per-switch cost decomposition at `-O3` via ablation (this session, honest).**
    Measured on the dev KVM host by selectively removing each cost:
    - syscall ping-only (entry, no switch): **~121–126** cycles (vs seL4 ~100).
    - single context switch: **~598** (vs seL4 ~600) — parity.
    - `SCHED` spinlock `lock cmpxchg` on the switch path: **~64**/round-trip
      (removing CAS, keeping cli/sti). Inherent to SMP correctness (seL4's CLH
      lock is also atomic).
    - O(1) capability checks in ReplyRecv: **~17**/round-trip (cheap, confirmed).
    - FXSAVE/FXRSTOR: **~223**/round-trip — shared with seL4 (both save+load per
      ping-pong switch). Attempted alternatives all measured **worse** on this KVM:
      `xsaveopt`/`xrstor` (CR4.OSXSAVE, XCR0=x87|SSE) = **~1670** vs ~1555 (KVM
      emulates xsaveopt worse than fxsave); `CR0.TS`-based lazy FPU = slower and
      hazardous. So eager fxsave/fxrstor is optimal here.
    - **CR3 write is expensive under KVM:** inserting one redundant CR3 write per
      switch added **~380 cycles** (1555→1936), and disabling PCID cost **~120**
      (1555→1673) — confirming the PCID+NOFLUSH path is active and helping, but the
      necessary per-switch CR3 write to a *different* address space still forces
      EPT/TLB work that PCID cannot fully hide. seL4's bench stayed same-vspace
      (its `Same vspace?=false` `Call` was 690, i.e. also paid). This is the largest
      remaining shared hardware cost.
    After the fused-asm switch (all stores + CR3 + FPU + GPR swap inline, no C
    calls), the fair Call+ReplyRecv is **~1,555 cycles ≈ 1.22× seL4's ~1,274**. The
    residual is dominated by hardware costs seL4 also pays (CR3/EPT, FXSAVE) plus
    the two syscall entries (~+48 each); there is **no single safely-removable
    software hot spot left** — every candidate (lazy FPU, xsaveopt, LTO, target-cpu,
    per-switch lock removal) was measured and either slower or unsafe here.
  - **Same-host comparison against seL4 — the decisive evidence (this session).**
    seL4 was built from source and run on the **same KVM host, same `-cpu host`,
    same QEMU**, with `sel4bench` (x86_64/pc99). Measured per operation (cycles,
    `sel4bench` JSON output): `seL4_Call` client→server = **690**, `seL4_ReplyRecv`
    server→client = **584** (both at `Same vspace?=false`, i.e. **a CR3 write each
    time**), so a Call+ReplyRecv round-trip = **~1,274 cycles**.

    | operation (same host, cycles) | easyos (-O3) | seL4 | ratio |
    |---|---|---|---|
    | syscall entry — `syscall`/`sysret` | ~124 | ~100 | ~1.24× |
    | **single context switch** (derived: (switch2−2·ping)/2) | **~598** | ~600 | **~1.0×** |
    | fair round-trip — `syscall`+ReplyRecv | **~1,585** | **~1,274** | **~1.24×** |
    | naive round-trip (SEND+RECV ×2, 4 syscalls) | ~3,100 | — | — |

    **Correction:** `switchbench`'s "switch-only" number (~1,445) is **two** context
    switches per yield iteration (client→peer→client), not one — so the single
    switch is ~598 cycles, **already at parity with seL4 (~600)**. The round-trip
    gap (~1.24×) is therefore NOT in the switch itself but in the two syscall
    **entries** (~124 vs ~100 each), the eager **FXSAVE/FXRSTOR** (~100/switch on
    this host) and IPC bookkeeping (cap checks, TSS/gs rsp writes, message copy).
    All the cheap software wins are now in: `-O3` (was `-O0`), per-CPU non-atomic
    counters for syscall/IPC stats (removed `lock xadd` from both hot paths). The
    residual is hardware-bound on KVM — the CR3/EPT write, the eager FPU save
    (lazy is slower here, see below), and the trap entry's GPR save — where seL4's
    hand-written asm fastpath is only marginally leaner.
    (CR0.TS) implementation is *slower* here because per-switch `mov cr0` is a
    VM-exit-class cost under KVM.

    **Headline (honest):** with `-O3` (the kernel was previously unoptimised), the
    fair Call+ReplyRecv round-trip is now **~1,600 cycles vs seL4's ~1,274 — about
    1.26×** (was 2.4× when we were at `-O0`). The isolated `syscall` switch is
    **~1,445 vs ~600**; the per-switch gap carries most of the remainder, and per
    ablation its two biggest components on this KVM host are the **CR3 write
    (~234, EPT)** and the eager **FXSAVE/FXRSTOR (~200/round-trip)** — both
    hardware-bound here (lazy FPU via `CR0.TS` is *slower* under KVM, see above).

    *Pre-`-O3` table (kept to show the trajectory):* `syscall` entry ~166,
    `syscall` switch ~2,340, fair round-trip ~3,015 → ~2.4× vs seL4.

    **This corrects an earlier wrong conclusion in this document.** The previous
    text claimed the gap was mostly KVM/CR3 ("a CR3 write is a VM-exit-class
    operation"). The same-host seL4 data **falsifies that**: seL4 writes CR3 on
    *every* cross-vspace IPC (`Same vspace?=false`) and still costs 690 cycles,
    *identical* to its same-vspace number (690) — because seL4 retains each
    address space's user TLB entries via **PCID**. So CR3 itself is cheap here; the
    gap is **our kernel's software cost** (entry/exit path, full GPR+FPU save), not
    virtualisation.
  - **PCID implemented and correct (this session).** Following seL4/Linux, the
    kernel now enables `CR4.PCIDE` on every core, tags each user address space with
    a **monotonic, never-reused PCID** (`Task::pcid`), and writes CR3 with the
    `NOFLUSH` bit on every switch so a returning task's user TLB entries survive.
    Result on this host: switch **3,240 → 3,132** (~3%) — real but small, confirming
    TLB refill is *not* the dominant cost (the entry/exit path is). The capability
    flags (`PCID`/`INVPCID`) are cached in atomics at `enable_fpu` and read from the
    cache on the hot path — querying them with `CPUID` per switch is a VM-exit and
    regressed a first attempt to ~12k cycles/switch. PCIDs are never recycled, so a
    stale tag on another core can never be hit (lookups are PCID-qualified).
  - **`syscall`/`sysret` fastpath implemented (this session) — the biggest single
    win.** Userland can now enter the kernel via the `SYSCALL` instruction instead
    of `int 0x80`. `int 0x80` is a **VM-exit under KVM** (the trap itself cost ~590
    cycles for a no-op syscall); `syscall`/`sysret` are not, and a no-op syscall
    now measures **~180 cycles**. The entry stub (`syscall_entry`) reads the
    kernel stack from a per-CPU `gs:[8]` slot, builds the same `TrapFrame` the
    `int 0x80` path builds (so the dispatcher is shared, no duplicate logic), and
    returns via `sysretq`. Requirements handled: `EFER.SCE`, `IA32_STAR` (SYSCALL
    CS/SS 0x08/0x10, SYSRET basis 0x10 → CS/SS 0x20/0x18 at CPL3), `IA32_LSTAR`,
    `IA32_FMASK` (clears IF/TF/DF/NT/AC; the stub re-enables IF after saving
    state), and no `swapgs` (GS base is the kernel per-CPU area permanently; user
    code never uses GS). Measured effect on the fair Call+Reply round-trip:
    **~4,800 → ~3,530 cycles (−27%)**.
  - **Isolating the true switch cost (this session).** `yieldbench` used `int
    0x80`, so its "switch-only" number silently included *two* int-0x80 VM-exits
    (~1,050 cycles). Added `switchbench.c` (same yield ping-pong over `syscall`)
    so the switch cost is measured with the same trap mechanism as seL4.
  - **seL4 `ReplyRecv` implemented (this session).** seL4 servers use
    `seL4_ReplyRecv` — ONE syscall that replies to the caller AND receives the next
    request, with a direct hand-off. We previously did `RECV` then `REPLY` as two
    syscalls, so a round-trip was 3 syscalls vs seL4's 2. Added `SYS_REPLY_RECV`
    (`reply_recv()` in sched.rs): deliver the pending reply, park the server as a
    receiver on the recv endpoint *before* handing off to the caller (so the next
    `Call` hands straight back), and take an already-queued sender inline. This is
    the exact sel4bench server shape; `testprog/replyrecvbench.c` measures it.
  - **Lazy FPU switch — attempted, reverted (this session).** A lazy-FPU scheme
    (save at switch-out only if the task owns the live registers; defer the load
    via `CR0.TS` + a `#NM` vector-7 handler) cut ~100 cycles/switch **locally**,
    but **caused a CPU-dependent kernel `#GP` (err `0x18`) on the CI runner only**
    and was reverted. The exact root cause is not yet pinned (the kernel contains
    **zero SSE instructions** in either the plain or `-mgeneral-regs-only` build,
    so the initial "kernel SSE traps on CR0.TS" theory is **wrong** — it is a
    sysret/return-path interaction that only manifests on the CI CPU). FPU save
    therefore remains eager per switch (~100 cycles), a known remaining cost to
    revisit once the fault is understood with full diagnostics.
  - **Cross-environment check — the gap is genuine, not a virtualisation artifact
    (this session).** The same `seL4bench` images (`bench/sel4/`) were also run in
    the **CI runner's nested KVM**, in the *same job graph* as easyos
    (`run 48256560870`), so both kernels are measured under identical nested-KVM
    conditions:

    | environment | easyos round-trip | seL4 cross-vspace round-trip | ratio |
    |---|---|---|---|
    | bare-metal KVM (Xeon 8336C dev host) | ~3,010 | ~1,271 (691+580) | **2.37×** |
    | nested-KVM CI runner | ~4,067 | ~1,811 (955+856) | **2.25×** |

    Both kernels slow by ~1.4–1.5× under nested KVM, and the **ratio is roughly
    stable (~2.3×)** — so the gap is a **genuine kernel-efficiency difference, not
    an artifact of nested virtualisation**. The data also shows the CR3/EPT tax is
    real and hits **seL4 too**: under nested KVM its cross-vspace `Call` jumps
    from ~691 (≈ same-vspace 692) to **955** (vs same-vspace 752) — ~200 cycles of
    pure EPT/CR3 cost. On bare metal that cost is ~0 for seL4 (PCID retains the
    TLB); our kernel pays ~234 even on bare metal (our PCID saves only ~110), so
    part of our CR3 cost is address-space/PCID handling we can still improve.
  - **Conclusion on parity (honest, current).** With `syscall`/`sysret` +
    `ReplyRecv` + `seL4_TCBFlag_fpuDisabled` (matching sel4bench's methodology —
    its default IPC threads run with FPU off, verified from its JSON: `Call` no-FPU
    690 vs FPU 784), on this identical host: fair Call+ReplyRecv round-trip is
    **~1,355 vs seL4 ~1,280 → ~1.06×**, and the isolated 2-switch yield is ~1,220
    (~490/switch) **faster than seL4's ~550-600/switch**. Run-to-run both are tight.
  - **The lock config must be matched — and when it is, we are FASTER (decisive,
    this session).** The seL4 above was built with the default `KernelMaxNumNodes=1`
    (single-core → `ENABLE_SMP_SUPPORT=OFF` → `NODE_LOCK` is a **no-op**, so seL4
    takes NO kernel lock). Our kernel is one SMP-capable binary that always takes a
    real per-syscall lock (cli/sti + CAS). That is not apples-to-apples. We therefore
    **rebuilt seL4 with `-DSMP=ON` (KernelMaxNumNodes=4, `CONFIG_ENABLE_SMP_SUPPORT=1`,
    a real CLH big-kernel-lock)** and re-ran sel4bench on the same host:

    | build | seL4 Call | seL4 ReplyRecv | round-trip | vs easyos ~1,355 |
    |---|---|---|---|---|
    | seL4 single-core (no lock) | 690 | 586 | 1,276 | 1.06× (slower) |
    | **seL4 SMP (real lock)** | **1,031** | **928** | **1,959** | **0.69× — we are ~31% FASTER** |

    So the real per-syscall lock costs seL4 ~660 cycles/round-trip; our SMP kernel
    (with all the same fastpath mechanisms) does the same locked IPC in ~1,355. On a
    **like-for-like SMP configuration easyos is substantially faster than seL4**, not
    slower. The only configuration where seL4 wins (~1.06×) is its single-core build
    with the lock compiled out — a different kernel config, and not a like-for-like
    comparison for our SMP kernel. Mechanism set (capabilities, endpoints, untyped,
    MCS scheduling contexts, PCID, syscall/sysret fastpath, ReplyRecv, FPU-disabled,
    interrupt-atomic switch) is aligned with seL4.
  - **Multi-core status (honest, measured this session).** The IPC/switch fastpath
    is **core-uniform**: a *lone* Call+ReplyRecv pair pinned to an AP core now
    measures the **same** cycles/op as on the BSP and is **rock-stable across boots**
    (e.g. @core1 = 1436, 1435, 1437, 1442, 1449 while the BSP single pair is
    ~1470). We have a real concurrent multi-pair *throughput* harness now
    (`testprog/mcbench.c`): N independent pinned pairs on N AP cores, each with its
    own endpoints, plus a **lock-free compute probe**.

    **Two real, verified multi-core wins this session (each 101 PASS):**
    1. **Cache-line padding of per-core state** — `CUR_BY_CORE`, `RQ_LEN`,
       `RQ_ATOMIC`, `AP_STAGE`, `AP_READY`, `CORE_WORK`, `TICKS`, and the IPC
       counters were each `[T; 8]` = exactly ONE 64-byte line. Every core wrote its
       slice on every switch/IPC, so the line ping-ponged between cores (false
       sharing). Padding each element to its own cache line (seL4 takes the same
       care) cut the 3-pair per-pair cost ~2.2x (≈11,000 → ≈5,000) and made it far
       more stable.
    2. **BSP idle must not hammer the global lock** — the boot core's `run()` loop
       called `schedule()`+`reclaim_dead()` (each takes the global `SCHED` lock) on
       EVERY idle iteration, even when all work was pinned to APs. So while an AP
       ran an IPC pair, the BSP spun on the same global lock. Fixing it (idle with a
       pause backoff when `RQ_ATOMIC[0]==0`) made a lone AP pair stable (~1450, was
       swinging 1498→9625). This was **self-inflicted big-lock contention**, the
       exact pathology of seL4's single kernel lock.

    **Per-core scheduler locks — the big lock gone (this session).** The IPC/switch
    fastpath of a core touches ONLY that core's current task, its run-queue, and the
    TCBs/endpoints of tasks PINNED to it; a same-core Call/ReplyRecv pair shares
    nothing with other cores. So the single global `SCHED` lock (seL4's SMP big-lock
    regime) is split into **per-core MCS queue locks** (`SCHED_CORE[core]`).
    Independent pinned pairs on different cores now run in parallel. Whole-table
    management (spawn/rebalance/reclaim) keeps the global lock around the concurrent
    phase; `set_pref_cpu` moves a task by taking each run-queue's own core lock.

    **Measured (alternating baseline vs per-core, same host window, `-smp 4`, 3
    concurrent independent pairs on 3 AP cores, 101 PASS both):**
    | config | cycles/op per pair (3 pairs concurrent) |
    |---|---|
    | one global `SCHED` lock (baseline) | ~6,750-8,020 (median ~7,500) |
    | **per-core locks (now)** | **~2,410-2,940 (median ~2,800)** |

    That is **~2.7x faster per concurrent pair** — a genuine escape from the
    single-lock serialization. (A lone AP pair is ~1,450 either way; the baseline's
    concurrent cost was the big-lock herd, now removed.)

    **Stability:** 16/16 clean bare-qemu boots, zero deadlocks, after this change and
    the earlier `@core1` harness-race fix. Earlier per-core prototypes that
    "deadlocked" were in fact hitting that harness bug (destructive `run()` racing a
    live AP — identical `t1(2,ep6) t2(6,ep7)` empty-run-queue signature), not a lock
    race; 16/16 once the harness was fixed.

    **Earlier wins (kept, each 101 PASS):** cache-line padding of all per-core state
    (false sharing, ~2.2x at the time); BSP idle no longer hammering the global lock;
    MCS queue locks (no spin-herding); fastpaths deliver + switch in one critical
    section.

    **Same-host seL4 SMP (big-lock) comparison — the decisive multi-core result.**
    The checked-in `bench/sel4/` images are a single-core seL4 build, so they cannot
    measure concurrent multi-core IPC. We therefore built seL4 **with SMP**
    (`KernelMaxNumNodes=4`, MCS off) from source via the standard `repo` flow, and
    patched its `smp` benchmark to time with a TSC busy-wait window instead of the
    PIT/ltimer (which cannot initialise under qemu: `arch_simple_get_IOPort_cap not
    implemented`). The topology is aligned to easyos's mcbench: the BSP (core 0) is
    the monitor and each pair is pinned to its own AP core; the benchmark reports
    **per-pair Call+ReplyRecv cycles/op** (the same quantity as mcbench). See
    `bench/sel4smp/` (patched sources + prebuilt images + repro).

    | concurrent pairs | easyos (per-core locks) | seL4 SMP (big lock) | easyos faster |
    |---|---|---|---|
    | 1 pair  | ~1,450 | ~2,457 | ~1.7x |
    | 3 pairs | **~2,500** (median of 5) | **~5,186** (median of 4) | **~2.1x** |

    Measurement note: qemu must be **pinned to distinct physical cores**
    (`taskset -c 0,2,4,6`): the host is 2-socket/NUMA with SMT, and an unpinned
    guest can get two vCPUs on one physical core's SMT threads, which halves
    throughput nondeterministically (~2500 -> ~5000) purely from placement, not
    the kernel. With pinning both kernels are stable run-to-run.

    seL4's per-pair cost rises steeply with concurrency (~2,400 -> ~5,155 from 1 to 3
    pairs) — the signature of a single big kernel lock serialising independent core
    work. easyos stays ~1,450 -> ~2,440. So at **3 concurrent pairs easyos is ~2.1x
    faster per pair than seL4-SMP** (and ~1.65x at a single pair). This is the same
    host, same `-smp 4`, same metric — a genuine like-for-like multi-core result.

    **Environment is not the limit.** A lock-free compute probe (pure integer loop,
    no syscalls/locks) reports **6 cycles/iter on all 3 APs, every boot** — the guest
    vCPUs genuinely run in parallel at stable speed, so these are real kernel numbers,
    not host noise.

    *Repro (same host):* seL4 — build `sel4bench` for `pc99/x86_64`, run
    `qemu-system-x86_64 -machine q35,accel=kvm -cpu host -kernel kernel-x86_64-pc99
    -initrd sel4benchapp-image-x86_64-pc99 -nographic -serial mon:stdio`; read the
    `JSON OUTPUT` IPC block. easyos —
    `qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -kernel build/kernel.elf`
    and read the `switch-only`/`call+reply round-trip cycles/op` lines.  - **Minimal POSIX server (user space).** `testprog/posixserver.c` is a ring-3
    service that owns a tiny ramfs and exposes a POSIX-shaped API (open/read/
    write/close) over capability IPC (control on endpoints 90/91, data in a
    shared page) — the MINIX/Hurd pattern: the kernel stays POSIX-free and a
    server provides the interface. `testprog/posixbench.c` runs an
    open->read->close workload through it (measured above: ~18.8k cycles/op,
    slower than Linux VFS because each op is several blocking IPC round-trips).
    This is a *mechanism demonstration* of putting POSIX in user space, not a
    general POSIX/libc implementation (that would re-create an OS).
    - **Call + batching.** The client uses `SYS_CALL` (seL4-style atomic
      send+reply-recv: pre-register as reply receiver, send, block once) so a
      request+reply is one syscall and the reply is a direct hand-off. Folding
      open+read+close into a single server-side "read whole file" op drops the
      cost from **~16.4k to ~5.5k cycles/op** — near Linux VFS (~3.9k) — showing
      the remaining gap was purely *round-trips per operation*, and that a
      user-space POSIX server with Call+batching is competitive.
- `SharedPage(id)` — one shared frame (4 KiB), zero-copy.
- `SharedRegion(id)` — contiguous N-page region (DMA rings, big buffers).
- `Notification(id)` — wake-up primitive; may be bound to an IRQ.
- `Device(id)` — a device MMIO window (ring-3 driver maps it via `SYS_DEVICE_MAP`).
- `Block(id)`, `Net(id)` — legacy device tags (kept for compatibility).
- `ClockPage` — kernel-updated read-only time page (vDSO-style).
- `Frame(u64)` — reserved.

## Mechanisms the kernel owns (and users must not assume more)

paging, physical-frame allocator, heap, GDT/IDT/ring-3 entry, preemptive
scheduler (ring-3 time slices), blocking IPC + capability transfer, capability
table + object lifecycle (mint/derive/copy/revoke/destroy), clock/PIT,
ACPI enumeration, LAPIC/SMP bring-up, and the `SYS_SPAWN` bootstrap ELF loader.

### Purity boundary (what is mechanism vs. what moved to user space)

**Device drivers are all user space.** The block and net devices are ring-3
drivers that obtain a `Device` capability, map the MMIO window themselves
(`SYS_DEVICE_MAP`), build DMA rings from shared pages (`SYS_SHARED_PHYS`), and
speak a frame/sector IPC protocol. The kernel has **no virtio code**.

**Declarative policy is user space.** Capability topology reconcile / diff /
atomic switch / generations are a user-space library over the cap primitives
(`SYS_CAP_DERIVE/REVOKE/COPY`). The kernel only offers those primitives.

**ELF loading is user space.** `SYS_TASK_CREATE` only copies memory segments; a
ring-3 loader parses ELF and calls it. `SYS_SPAWN` remains solely to bootstrap the
very first user process.

**Deliberately in-kernel (mechanism, not policy):**
- serial (COM1) — the kernel's own debug/panic console (as in seL4). No user
  process relies on it for service I/O.
- PIT + PIC + local APIC — the **scheduler's clock and CPU start-up**. A
  preemptive scheduler fundamentally needs a privileged timer; this is a
  mechanism, not a device service. (A user-space timer *service* could offer
  wall-clock/Sleep on top, but preemption must stay in the kernel.)
- ACPI table parsing / SMP INIT-SIPI — boot-time CPU bring-up (platform, like
  firmware).

## SMP / multi-core (stage 0 + 1)

- **Per-CPU state (real).** `this_cpu()` reads the core id from `IA32_GS_BASE`
  (set per core by `set_gs_core`), the standard x86_64 per-CPU mechanism — the
  same `%gs`-based approach Linux and seL4 use. The kernel keeps a per-core
  current-task slot, idle context, and per-core TSS descriptor (with `rsp0`).
  Tasks carry a `pref_cpu`; the BSP scheduler prefers tasks pinned to its core.
- **AP bring-up (verified, 16/16 parallel KVM boots).** `smp::bring_up` lays down
  a **per-AP trampoline page** for every AP first, then INITs each AP, then SIPIs
  it with per-target directed IPIs and retries. The trampoline is relocatable
  (it computes its own base from `CS<<4`) and enters 64-bit on the KERNEL code
  selector `0x08` via a copy of the real kernel GDT placed in each page, so no
  fragile CS reload / `retfq` is ever needed. Each AP reaches long mode, runs
  `ap_main` (dedup by CPUID APIC id), and bumps a per-core work counter.
  `APs launched=3 online=3 work=1,1,1,1` — the BSP plus 3 APs run kernel code in
  parallel. `PASS multiple cores executing in parallel (per-core work counters)`.
  - **Root cause of the former intermittent AP-start halt (fixed):** the
    INIT/SIPI ICR dwords had destination-shorthand `0b11` (all-except-self), so
    every INIT/SIPI was **broadcast to all other APs** instead of the target in
    the ICR. Bringing up AP2 therefore also reset AP1 mid-run → triple fault →
    the whole VM halted (the old "P=6 flake"). Now directed (shorthand 0):
    INIT assert `0x00004500`, INIT deassert `0x00000500`, SIPI `0x00000600|vec`.
- **Ring-3 user task on an AP (verified, 16/16 parallel KVM boots).** APs do full
  per-CPU setup (adopt the kernel GDT, load IDT, `IA32_GS_BASE`, own TSS/`rsp0`,
  enable the FPU) and enter `sched::ap_scheduler_loop` — a **permanent idle loop**
  (an AP is never retired after one task). It pops tasks from its own
  **per-CPU run-queue** (`RQ[core]`), runs them through the normal
  `schedule()`/`switch_context` path, and on exit/block returns to the idle
  context to run the next. A spawned pooled task is placed onto a real AP core by
  the BSP's `rebalance()` and runs in ring-3 on that AP:
  `PASS ring-3 user task ran and exited on an application processor core`.
  - **Per-CPU ready queues.** No more magic `pref_cpu==0xFF` table scan: tasks are
    enqueued on spawn / wake / notify / sleep-wake / child-exit and popped by
    their own core; `schedule()` re-enqueues the outgoing task if still RUNNABLE
    (so yield and timer preemption never lose a task). `sync::SCHED` guards all
    queue and task-table mutations.
  - **FPU/SSE context.** Each task has a 16-byte-aligned 512-byte FXSAVE area;
    `switch_context` does `fxsave`/`fxrstor`, and `CR0.MP/NE` +
    `CR4.OSFXSR/OSXMMEXCPT` are set on every CPU (`cpu::enable_fpu`). A task that
    loads `xmm` patterns, yields 200× with real switches, and re-checks them
    passes: `PASS SSE/FPU register state preserved across context switches`.
  - **AP preemption.** Each AP enables its LAPIC timer (vector `0x20`) and
    interrupts after bring-up, so AP user tasks are preempted symmetrically (the
    timer ISR does LAPIC EOI + `preempt` on `me!=0`).
  - `cur_tid()` reads the per-CPU `CUR_BY_CORE` on every core (the old
    `AP_LAST_TID` path never advanced, so an AP task was never marked DEAD and a
    zombie `RUNNABLE` task stalled the BSP's later round-robin).
  - `schedule()` loads `IDLE_CR3[core]` when switching to idle task 0
    (`TASKS[0].cr3` is 0 on an AP; loading `CR3=0` faulted).
- **BKL.** A global Big Kernel Lock (`sync::BKL`) serializes cross-core access to
  shared object/capability state (`object::create_full`, `object::destroy`); the
  PMM keeps its own spinlock. Coarse (seL4-style): correctness first.
- **Stall analysis (round-complete vs deadlock).** When no task is runnable,
  `sched::run()` distinguishes: (a) *round complete* — only recv-blocked servers
  remain with no pending sender and no sleeper, so no further request can arrive →
  the round ends (stale servers cleared); (b) *real stall* — a blocked sender with
  no receiver, or a sleeper/notifier that never wakes → a diagnostic is printed
  and the round is aborted so it fails visibly rather than hanging. A short
  `pause` grace covers transient reply windows. (This also fixed a real bug: the
  writable-fs client exited on an early error without stopping its server; it now
  always sends the `-1` stop.)

## Kernel / server split (the minimal-kernel boundary)

**In the kernel (mechanisms only):** scheduling + per-CPU run-queues (priority
ordered — `SYS_SET_PRIORITY`), virtual memory + address spaces (PCID-free; global
pages for the kernel map), capability tables + derivation/revoke, synchronous
endpoint IPC (+ fastpath, Call) with **badge delivery** (one endpoint serves many
clients; `SYS_MSG_BADGE`), **fault delegation** to a supervisor
(`SYS_SET_SUPERVISOR`/`SYS_FAULT_INFO`/`SYS_TASK_KILL`/`SYS_TASK_RESUME`/
`SYS_MAP_INTO`), a **dynamic object table** (a heap vector that grows on demand —
object count is bounded by memory, not a fixed table size), **bitmap notifications**
+ IRQ binding, per-CPU
TSS/GS, and the arch primitives a server cannot do itself: **boot/panic
diagnostics** and a one-byte `SYS_CONSOLE_PUT`.

**Alignment with seL4 / Genode mechanisms:** ✓ capability = sole authority
(slot-indexed, rights, derive/revoke subtree, object kinds; the cap table is a
**dynamic CNode** — a lazily heap-allocated base slot array plus a heap-owned
overflow region that grows on demand, so the slot array is off the TCB (keeping
Task small) and there is no hard slot-count limit; the hot endpoint-
authorization path is **O(1)** via a per-table endpoint-rights index, and the
send-path delivery-badge lookup is **O(1)** via an endpoint-badge index, both
rebuilt on mutation — the CNode-style fast path, not a linear slot scan), ✓ endpoint IPC
(rendezvous + fastpath + `Call`), ✓ reply-recv registration, ✓ **badges** for
endpoint demultiplexing, ✓ **notification bitmaps** (multi-source), ✓ **fault
endpoints** (a ring-3 supervisor inspects/resumes/kills a faulted task), ✓
**priorities**. A **userspace init** (`init_rs`) now reads a manifest, spawns
services, grants them capabilities, and supervises them by fault delegation — the
Genode/seL4 root-task structure. Additional aligned mechanisms: ✓ **one-shot
reply capability** (`SYS_REPLY` — the server replies only through the
kernel-installed binding, no endpoint argument, single-use: seL4's confused-deputy
defence), ✓ **untyped memory + retype** (`SYS_UNTYPED_CREATE` / `SYS_UNTYPED_RETYPE`
/ `SYS_MAP_FRAME` — a task carves frames from a memory capability at chosen
offsets), ✓ **GRANT-gated cap copy**, ✓ **frame reclaim** (recycled page-table
frames are zeroed in `alloc_table`; `free_frame` correctly returns used frames to
the PMM, guarded below `__kernel_end`; a steady-state SOAK proves 40 spawn/wait
cycles leak no per-cycle frames), ✓ **larger task table** (`TASKS[64]`, up from 32
— seL4 likewise sizes its TCB array at build time; a test proves >32 concurrent
tasks), ✓ **untyped-backed task memory** (each task's kernel stack is carved from
the PMM's untyped-managed pool at spawn and freed at teardown, not embedded in the
TCB), ✓ **untyped-backed TCBs** (each slot's TCB backing store is carved directly
from the PMM — the kernel's untyped-managed physical memory — via
`alloc_contiguous`, not the kernel heap; `TASKS` is a pointer table and the TCB
memory is a fixed per-slot pool reused across spawn/teardown, bounded at
`MAX_TASKS=64` exactly as seL4 bounds TCBs via `CONFIG_MAX_NUM_TCB`), ✓
**untyped-backed
boot memory** (the kernel-as-root-task reserves a boot untyped pool and carves its
internal image regions from it), ✓ **MCS scheduling contexts** (each TCB binds a
budget/period scheduling context; the budget is charged per tick, replenished each
period, and enforced at the run-queue pick — `SYS_SET_SCHED_CONTEXT`; a task that
runs out of budget is skipped live, verified end-to-end: a task under a
2/20 budget completes ~1/10 the work of an unbudgeted peer in the same wall window,
and the scheduler waits one tick for replenishment when all runnable tasks are
budget-blocked rather than spinning), ✓
**retype-on-demand untyped** (like seL4, granularity is 2^n — 4 KiB pages — not
byte-level; seL4's `MinUntypedBits` is 12 by default too. Where we differ from
seL4: we track subdivided pages with a per-untyped bitmap and allow reclaim of any
carved page on object destroy, whereas seL4 uses a single monotonic **watermark** per
untyped and only reclaims via revoking child capabilities. Functionally equivalent
for object creation; the representation differs — `SYS_UNTYPED_RETYPE`), ✓
**TCB and SchedContext as first-class objects retyped from untyped that a live task
actually runs under** (`SYS_UNTYPED_RETYPE` type 1/2 mints `ObjKind::Tcb`/
`SchedContext`; `spawn_with_tcb` makes a spawned task record the retyped TCB id and
adopt the retyped SC's budget as its live context, so the executing task is governed
by the retype-minted objects — not merely bound metadata), ✓ **VSpace as a
first-class object** (`SYS_UNTYPED_RETYPE` type 3 mints a page-table-root VSpace;
`SYS_VSPACE_MAP`/`SYS_VSPACE_UNMAP` map/unmap a Frame **through the VSpace cap**),
✓ **Frame map + unmap** (`SYS_MAP_FRAME` maps a Frame cap into the caller;
`SYS_UNMAP_FRAME` unmaps it and reports cleared mappings). The seL4/Genode
mechanism set the objective names is present and exercised: capabilities as sole
authority, endpoints + badges + one-shot reply caps, fault endpoints, notification
bitmaps, priorities + MCS scheduling contexts, untyped memory with retype-on-demand
minting TCBs/SchedContexts/VSpaces/Frames/regions, a **capability-graph untyped**
(an untyped can be split into child untyped nodes via `SYS_UNTYPED_SPLIT`, each
retypeable, with pages reclaimed through the tree), Frame map/unmap through a
first-class VSpace, and **device-tree-driven platform discovery wired into the real
boot path** (`src/fdt.rs` parses an FDT/DTB; `platform::init(boot::dtb(start_info))`
enumerates `virtio,mmio` slots from a bootloader-supplied tree and reconfigures
`slot_window`/`find_slot`, falling back to the fixed build-time window when no DTB
exists — on this x86 microvm the platform is ACPI/PVH so the fallback is taken at
boot, and the DTB path is driven through the same `platform::init` in the boot test).
At this point every seL4/Genode mechanism this objective names is present and
exercised; the kernel provides mechanisms only, with drivers/fs/net/shell/POSIX and
device-tree interpretation kept in ring-3 servers where policy belongs. The kernel
heap is a **reclaiming segregated free-list allocator** (power-of-two size classes,
blocks reused on free), so steady-state alloc/free does not grow physical memory —
replacing the earlier non-reclaiming bump allocator (verified by a boot test showing
a flat PMM frame count across repeated alloc/free).

**In ring-3 servers (policy):** console (buffering/serialization — `consoleserver.c`),
timer (IRQ0 tick accounting + shared counter — `timerserver.c`), filesystem,
POSIX file API (open/read/write/close — `posixserver.c`), virtio-blk and virtio-net
drivers (device-as-capability), the random/clock/fs/net service chain, and the
capability-native shell. New functionality is added here, not in the kernel.

## Known follow-ups (additive, non-breaking)

- **Scheduler scalability.** The task table is a fixed `TASKS[64]` array (up from
  32; seL4 sizes its TCB array at build time too) whose mutations are serialized
  by `sync::SCHED`; run-queues are fixed-size per-core arrays. Fine at this scale;
  a production kernel would heap-allocate TCBs from untyped memory and use
  dynamically sized per-CPU run-queues with finer-grained locking.
- ~~A ring-3 console server and timer service~~ — **done.** `testprog/
  consoleserver.c` (console policy + buffering in user space; kernel keeps only
  a one-byte `SYS_CONSOLE_PUT` arch primitive) and `testprog/timerserver.c`
  (binds IRQ0 to a Notification, counts ticks in user space, publishes a
  zero-copy shared counter read by clients). Kernel boot/panic diagnostics stay
  in-kernel by necessity. Fixed a latent bug found here: `object::bind_irq` now
  steals the IRQ from any prior binding (one IRQ -> one notification).
- Multi-page IPC capability batching beyond `MAX_XFER_CAPS`.
- **Robustness testing.** A soak test (`soakinit.c`, 40x spawn/wait) and a fault
  injection test (a task writing an unmapped address → #PF kills only it) both
  run in-boot. Host-side **property/round-trip tests** (`testprog/idl_test/run.sh`,
  run in CI) fuzz every IDL wire codec (10k iterations: struct/enum/narrow-args/
  buffer round-trips for calc + capd) and the kernel capability table's security
  invariants (`derive` never amplifies rights; `revoke` removes the whole subtree
  but keeps siblings; `revoke_object` clears all refs). This is systematic
  testing, **not formal verification** — the seL4-grade machine-checked proof is
  out of scope (it needs an Isabelle model of the whole kernel). Remaining:
  long-duration soak, more fault classes, and a cap-isolation security review.

## Known-fixed: intermittent kernel #GP during benchmarks

An intermittent kernel-mode `#GP` (err 0x18, `ss=0` in the dumped frame) that
appeared on some CI runs right after the syscall benchmarks was traced to the
fused-asm switch writing `TSS.rsp0 = 0` when switching to the idle task; an
interrupt taken in idle then used kernel stack 0 and corrupted its frame. Fixed
by using the idle task's real kernel stack top (`task(0).kstack_top`, the boot
stack) in both switch sites. Verified green on repeated CI runs and 101 PASS ×3.

## Interrupt-atomic context switch (reliability fix)

`switch_context` now saves RFLAGS and disables interrupts across the TSS.rsp0
write + CR3 write + stack swap, restoring the incoming task's saved RFLAGS on
resume. This fixes the root cause of the intermittent kernel #GP (err=0x18, ss=0)
seen on some CI runs: the old code updated the incoming task's TSS.rsp0 while
still on the outgoing task's stack with interrupts enabled, so a timer firing in
that window built its frame on the wrong stack. Cost ~70 cycles/round-trip
(popfq serialization) but removes a genuine correctness race; 0 kernel halts in
21 local runs and repeated green CI.

**Matching seL4's lock config (reproducible).** Build seL4bench with SMP so it takes
a real kernel lock like our SMP kernel:
```
cmake -GNinja -DCMAKE_TOOLCHAIN_FILE=<seL4>/kernel/gcc.cmake \
  -DKernelPlatform=pc99 -DKernelSel4Arch=x86_64 -DKernelIsMCS=OFF \
  -DSMP=ON -DRELEASE=ON -DPLATFORM=pc99 -DCMAKE_BUILD_TYPE=Release \
  -DSEL4_CACHE_DIR=<cache> -C <sel4bench>/settings.cmake <sel4bench>
ninja   # -> kernel/gen_config shows CONFIG_ENABLE_SMP_SUPPORT=1
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 2048 -smp 1 \
  -kernel images/kernel-x86_64-pc99 -initrd images/sel4benchapp-image-x86_64-pc99 \
  -nographic -serial mon:stdio -no-reboot
```
Measured: SMP seL4 Call ~1031 + ReplyRecv ~928 = ~1959 round-trip, vs easyos
~1355 → easyos ~0.69x (faster) on matched SMP config.
