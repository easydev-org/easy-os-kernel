# Changelog

## v0.0.1 — 2027-01-02

First seL4-aligned, three-architecture release of the easyos kernel.

### Highlights

- **seL4 ABI and object model**: seL4 syscall numbers and invocation labels
  (`abi/src/abi_invocation.rs`), 16-byte `cap_t` + 16-byte `mdb_node_t`
  (`cte_t` = 32 bytes), capability derivation/revoke (MDB), untyped retype,
  endpoint/notification/reply IPC, MCS scheduling contexts (budget/period/
  refills, timeout faults, yield-to), explicit PageTable/VSpace objects
  (ring-3 `Page_Map` never allocates intermediate tables), VCPU/EPT
  (x86_64/aarch64) and IOMMU.
- **In-object state, no global registries**: TCB/VSpace/VCPU/Notification/
  SchedContext state and their `Entry` records live in the objects' own
  untyped memory; Frame/PageTable/IOPort/IOSpace/EPT/ASID-pool/Endpoint/Reply
  are self-describing (capability fields or object memory). The `EPTS`,
  `IOPTS`, `IOPORT_REGS`, `ASID_POOLS`, `FRAMES`, `KERNEL_FRAMES`,
  `PAGETABLES`, `TCB_CTES`, `CNODES`, `CNODE_MAP`, `UNTYPEDS` and
  `TASKS_VEC` tables are gone.
- **Thread handles are `tcb_t*`**: no scheduler task table; the handle is
  the kernel pointer of the TCB object's in-memory state (0 = idle/none),
  thread iteration walks the live TCB objects, and queue links / reply / SC /
  notification binding fields store `tcb_t*` handles.
- **Per-arch decoders separated**: `src/arch/{x86_64,aarch64,riscv64}/syscall.rs`
  hold arch invocation labels, IRQ/IOPort/EPT/VCPU/PageTable/VSpace decoding,
  frame map/unmap extras, cap type words, arch object sizes/retype and
  VMM/TLS hooks (seL4 `src/arch/<arch>/object/*.c`); `src/syscall/` and
  `src/object/` contain no `cfg(target_arch)` branches.
- **Address-space layouts aligned with seL4 on all targets**: x86_64
  high-half (`PPTR_BASE`/`PPTR_TOP`/`KDEV_BASE`), aarch64 TTBR1 high-half
  kernel with TTBR0 per-task VSpace, riscv64 S-mode kernel with Sv39
  high-half layout (`PPTR_BASE = 0xffffffc000000000`, L2[256..512] shared
  kernel half, minimal M-mode SBI shim).
- **Build**: warning-free on x86_64, aarch64 and riscv64; `easyos_strict_sel4`
  compiles the easyos extensions out.

### Regression evidence

| suite | target | result |
|---|---|---|
| `ktest/build.sh` | x86_64 (KVM) | 899 passed / 0 failed |
| `ktest/build.sh` | aarch64 (TCG) | 746 passed / 0 failed |
| `ktest/build.sh` | riscv64 (TCG) | 733 passed / 0 failed |
| coreland `tests/issue46_smoke.sh` | x86_64 | PASS |
| coreland `tests/run_qemu.sh` | x86_64 | PASS |
| coreland `tools/reconfigured/smoke.sh` | x86_64 | PASS |
| coreland `tests/run_qemu_arch.sh` | aarch64 / riscv64 | PASS |

### Known limitations

- Formal verification is out of scope.
- VT-d/IOMMU on real hardware is not validated in CI (QEMU has no DMAR
  path); the DMAR parser, IOSpace and IO page-table objects are covered by
  `ktest`.
- easyos extensions (syscall delegation, timer notifications, extra
  fastpaths, aarch64 stage-2 root object, SMMUv3 helpers, nested-KVM
  compatibility) remain deliberate extensions beyond the seL4 ABI and are
  disabled under `--cfg easyos_strict_sel4`.
