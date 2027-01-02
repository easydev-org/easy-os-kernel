# easyos kernel — developer guide

This file is for maintainers: architecture, build/test workflow, conventions
and gotchas. Users start with [`README.md`](README.md); the ABI contract is in
[`docs/KERNEL-ABI.md`](docs/KERNEL-ABI.md), and seL4 alignment status in
[`docs/sel4-align.md`](docs/sel4-align.md).

## Repository layout

| path | contents |
|---|---|
| `src/arch/<arch>/` | per-architecture code (`x86_64`, `aarch64`, `riscv64`): boot/entry, paging, cpu/smp, timer, user mode, VMM/IOMMU, platform; `syscall.rs` holds the arch invocation decoders |
| `src/arch/interface.rs` | the `Arch` trait + `crate::arch::` free-function forwarders the shared core uses |
| `src/syscall.rs`, `src/syscall/<object>.rs` | architecture-independent seL4 syscall dispatch and per-object invocation decoders (seL4 `src/object/*.c`) |
| `src/object/` | object subsystem: `table` (Entry/live list), `untyped` (retype), `vspace`, `tcb`, `notify`, `virt`, `lifecycle` |
| `src/sched/` | scheduler: `mod` (queues/context switch), `task`, `ipc`, `fastpath`, `mcs` |
| `src/cap.rs`, `src/cspace.rs` | seL4 `cap_t`/`mdb_node_t`, CSpace lookups/derivation/revoke |
| `abi/` | `easy-abi` crate: syscall numbers, invocation labels, constants (shared with `easyrt`) |
| `easyrt/` | freestanding user runtime and its tests (`tests/abi_check.py`, `tests/base_linux_regress.sh`) |
| `ktest/` | self-contained kernel regression root task (boots the real kernel, checks the seL4 ABI/mechanisms) |
| `scripts/` | `build-full-arch.sh` (aarch64/riscv64 kernel build), `build-arch.sh` (mini kernel), SMMU scripts |
| `docs/` | ABI, seL4 alignment, comparison, plans |

## Build

```bash
./build.sh                                   # x86_64 product kernel -> build/kernel.elf
EASYOS_UP=1 ./build.sh                       # single-core (seL4 UP) configuration
bash scripts/build-full-arch.sh aarch64 OUT  # aarch64 kernel ELF
bash scripts/build-full-arch.sh riscv64 OUT  # riscv64 kernel ELF
```

Toolchain: `rustc` stable with the `x86_64-unknown-none`,
`aarch64-unknown-none`, `riscv64-unknown-none` targets; `ld`/`objcopy` from
binutils; QEMU (`qemu-system-x86_64`, `qemu-system-aarch64`,
`qemu-system-riscv64`). The build must be warning-free — treat new warnings as
errors.

Build cfgs (compiled-in features, all `cfg(...)`, default product build):
- `easyos_up` — single-core (seL4 `ENABLE_SMP_SUPPORT` off).
- `easyos_strict_sel4` — compiles out the easyos extensions (see
  `src/extension/mod.rs`); `extension::ENABLED == false`.
- `easyos_no_printing` — removes serial debug output.
- `selftest` — legacy in-kernel self-test build (not the product path).

## Test

```bash
bash ktest/build.sh x86_64      # KVM, ~900 checks
bash ktest/build.sh aarch64     # TCG
bash ktest/build.sh riscv64     # TCG
```

`ktest` builds the tiny freestanding root task (`ktest/src/main.rs`) and boots
it directly with the product kernel; it passes when the serial log ends with
`KTEST_SUITE_PASS` (and no `FAIL`). For the full boot chain (init + services)
run the coreland regressions from the `easy-os-coreland` repo:
`tests/issue46_smoke.sh`, `tests/run_qemu.sh`, `tests/run_qemu_arch.sh
{aarch64,riscv64}`, `tools/reconfigured/smoke.sh`.

Expected v0.0.1 baseline: x86_64 899/0, aarch64 746/0, riscv64 733/0.

## Architecture conventions

- **seL4 model, no easyos shortcuts.** Object state lives in the object's own
  untyped memory (TCB `cte_t[16]` + `TcbObjectState`, VSpace/Notification/
  SchedContext/Endpoint/Reply state, in-object `Entry`). No global object
  registries, no scheduler task table. A thread handle is the kernel pointer
  (`tcb_t*`) of its TCB's state, `0` = idle/none.
- **Per-arch code goes in `src/arch/<arch>/`.** The shared core (`src/syscall/`,
  `src/object/`, `src/sched/`, `src/syscall.rs`) must not contain
  `cfg(target_arch)` branches and must not name an arch module directly; add a
  function to `src/arch/<arch>/syscall.rs` (or the relevant arch module) and
  forward it through `crate::arch::arch_syscall` / `crate::arch::`.
- **Explicit page tables.** Ring-3 `Page_Map` never allocates intermediate
  tables (`FailedLookup` when a table is missing). `map_page_alloc` is a
  boot/kernel-only helper (kernel image, BootInfo, IPC buffers, device MMIO).
- **Address space.** All three architectures use the seL4 high-half layout:
  x86_64 `PPTR_BASE = 0xffffff8000000000`, aarch64 `PPTR_BASE`/TTBR1 root,
  riscv64 S-mode with `PPTR_BASE = 0xffffffc000000000`; `pa_to_va`/`va_to_pa`
  are the only allowed conversions. Hardware-boundary fields (PTE, CR3, EPT,
  VMCS, IOMMU) hold physical addresses; object ids/cap pointers are kernel
  pointers.
- **IPC buffer.** 1024 bytes at the VA supplied by `TCB_SetIPCBuffer`; kernel
  auto-allocation uses `IPC_BUF_VA + ((handle >> 12) & 0xff) * 4096`.
- **Locking.** `SCHED` serializes thread/queue state, `BKL` the big kernel
  lock for cross-object operations, `NOTIFY_LOCK` notification state; the
  order is `BKL` → `SCHED` → `NOTIFY_LOCK`. Preemption only happens on return
  to ring 3.
- **ABI changes.** `abi/src/abi_invocation.rs` is shared with `easyrt`; run
  `python3 easyrt/tests/abi_check.py` after changing syscall numbers or
  invocation labels. Kernel and easyrt must be updated together — no legacy
  compatibility paths.
- **Extensions.** easyos-only behaviour (syscall delegation, timer
  notifications, extra fastpaths, aarch64 stage-2 root object, SMMUv3/VT-d
  helpers, nested-KVM compatibility) is gated in `src/extension/` and must be
  compiled out under `easyos_strict_sel4`.

## Gotchas

- ktest runs with the real kernel: a kernel panic shows up as a missing
  `KTEST_SUITE_PASS`, not a build error — always check the tail of
  `build/ktest/serial-<arch>.log`.
- aarch64/riscv64 run under TCG; the timeouts in `ktest/build.sh` are much
  longer than x86_64 KVM. Don't lower them.
- The aarch64 non-SMP TCB is 2 KiB (`seL4_TCBBits = 11`); the TCB state must
  fit between `tcb_state_offset()` and `tcb_entry_offset()` (compile-time
  assert in `src/cap.rs`).
- riscv64 runs in S-mode with a minimal M-mode SBI shim in `.boot`;
  `this_cpu()` is derived from the SP offset into `_kernel_stacks` (no
  `mhartid` in S-mode). Sv39 roots have no spare L2 slot for metadata: the
  ASID lives in the VSpace object's `Entry`.
- `git`/network access needs the pod proxy
  (`https_proxy=http://mihomo.infra.svc.cluster.local:7890`).
