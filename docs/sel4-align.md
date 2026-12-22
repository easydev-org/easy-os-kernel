# seL4 alignment status (branch `sel4-align`)

Formal verification is explicitly out of scope; this tracks functional /
authority-model alignment with seL4 in the kernel repository, verified by
`ktest` on all three targets:

| target | accelerator | ktest |
|---|---|---|
| x86_64 | KVM | 1008 PASS |
| aarch64 | TCG (virt, secure=on) | 875 PASS |
| riscv64 | TCG (virt) | 918 PASS |

## Done

### Authority & boot model
- **No Root capability** (seL4 model): `ObjKind::Root` is gone. The boot CSpace
  holds `[0] ClockPage, [1] IRQControl, [2] Untyped, [3] Archive, [4] Tcb,
  [5] VSpace, [6] CNode-root` (the root task's own CSpace root CNode), `[7]`
  first free. `IRQControl` is the seL4 architecture object whose only method
  (`IRQCONTROL_M_GET`) mints an `IRQHandler`. Every task has a Tcb capability
  for itself (slot 60) and the creator of a task receives a Tcb capability for
  it (slot `3800 + tid`); all TCB operations are invoked on a Tcb cap and the
  `may_control` parentage bypass is deleted (authority = WRITE Tcb cap or self).
  The legacy magic root slot `0xffff_ffff` is rejected.
- **seL4 4-bit rights**: `READ, WRITE, GRANT, GRANT_REPLY`. On endpoints and
  notifications Read = receive/wait, Write = send/notify.
- **Boot untyped**: after PMM init the kernel hands the root task ONE
  2 MiB-aligned Untyped cap (slot 2) covering the remaining RAM. `UNTYPED_CREATE`
  is removed: user memory exists only via `Untyped_Split` / `Untyped_Retype`.
  `Untyped_Retype` has the seL4 signature `(type|size_bits<<32, root,
  node_index|node_depth<<32, node_offset, num_objects|untyped_offset<<32)`
  (easyos keeps the explicit untyped offset in the upper 32 bits of a5 and
  returns the first destination slot).
- **CPtr + MessageInfo/MR/IPC buffer**: every task has a per-thread IPC buffer
  page mapped at `IPC_BUF_VA` (`0x23_1000_0000` on riscv64; shared-VSpace
  threads at `IPC_BUF_VA + tid*0x1000`). Layout: word 0 `msgInfo`
  (`length[6:0], extraCaps[11:7], capsUnwrapped[15:12], label[51:16]`),
  words 2..9 MR0..MR7, words 14..21 extraCaps CPtrs, word 22 receive badge.
  `SYS_SEND/SENDV/SEND_CAPS`, `SYS_RECVV/RECVV_NB`, `SYS_CALL/CALLV/
  CALL_TIMEOUT`, `SYS_REPLY/REPLY_RECV/REPLY_RECV_REGS` all take the endpoint
  **CPtr** (`a0`) and carry the message through the IPC buffer; `SYS_WAIT`
  takes the target's Tcb cap slot. `TCB_CAP_IPC_BUF` (36) reports the VA.
- **Bootinfo page**: read-only page mapped at `user::STARTUP_VA` (magic
  `BOOTINFO`, version, untyped phys/bytes/slot, IRQControl slot, archive info,
  CPU count, PMM stats, `[13] Tcb slot [14] VSpace slot [15] CNode-root slot`).

### Objects / CSpace
- All capability operations are cap-invoked. CNode objects have a fixed size
  (`CapTable.bits`, 2^bits slots, `CNODE_M_SET_SIZE`) and the seL4 method
  signatures: `CNODE_M_COPY/MINT` `(dest_index|dest_depth<<32, src_root,
  src_index|src_depth<<32, rights[, badge])`, `CNODE_M_MOVE/ROTATE` `(dest,
  src_root, src)`, `CNODE_M_DELETE/REVOKE` `(index|depth<<32)`; the old
  `CAP_M_COPY(target_tid)` path is removed. Every task has a per-task CSpace
  root CNode (created at task creation). Derivation-tree revoke spans tasks and
  CNode tables.
- VSpace/Frame/Untyped/Endpoint/Notification/Reply/CNode/IrqHandler/TCB/
  SchedContext/Vcpu retypable from Untyped; sized Frames (4K/2M/1G), huge-page
  split, map-range batches, frame refcounts and deferred free.
- Fault-endpoint / syscall-delegation (seL4 fault endpoint + TCB register
  context, 22/36/35-word trap frames).
- MCS SchedContext (Configure/Bind/Unbind, multi-entry refill list, SC
  donation), reply objects (SaveCaller/Reply cap), IRQHandler
  (Get/BindNotification/Unbind), Notification/Tcb bind, Endpoint
  NBSend/CancelBadgedSends/YieldTo.

### Scheduling
- seL4 **domain scheduler**: `Task.domain` (default 0xFF unrestricted);
  `TCB_DOMAIN_SCHEDULE` (Tcb-cap extension 203), `TCB_SetDomain` (76),
  `TCB_GetDomain` (77, Tcb-cap); domain gating enforced in runqueue pick and
  pick_next.
- Priorities + MCP (SetMCPriority/GetMCPriority), affinity, MCS budgets.

### Kernel hardening (x86_64)
- SMEP/SMAP/UMIP + CR0.WP enabled at CPU init (user memory only reached via
  supervisor identity-mapped physical aliases).
- VT-x: host-state VMCS fields are kernel-owned (`vmwrite_field` allowlist),
  EPT violation GPA kept separate from exit qualification (`VCPU_FAULT_GPA`),
  `VCPU_SetTCB`/`GetTCB`, `VCPU_InjectIRQ` (VM-entry int-info 0x4016), guest
  FPU/XSAVE context saved/restored around VM entry.
- **EPT object model** (seL4 EPT page table): `src/arch/x86_64/ept.rs` builds
  and owns the 4-level EPT; `ObjType::Ept` / `ObjKind::Ept` (retypable from
  untyped, RT=10) with `EPT_MAP` / `EPT_UNMAP` / `EPT_TRANSLATE` (4 KiB and
  2 MiB leaves, R/W/X perms, conflict/alignment checks, WRITE/READ cap
  checks); `VCPU_SET_EPT`/`VCPU_GET_EPT` program/read EPTP (WB + 4-level);
  raw VMCS EPTP vmwrite is refused, so ring 3 never touches the EPTP or EPT
  tables directly. EPT map/unmap issue INVEPT single-context (guarded on
  CR4.VMXE) to drop stale guest TLB entries.
- **aarch64 EL2/VHE VCPU objects**: when the machine implements EL2
  (`qemu -machine virt,virtualization=on`), `_start` enables EL2 in EL3
  (`SCR_EL3.EEL2`) and runs the kernel at EL2 with VHE (`HCR_EL2.E2H=1,
  TGE=1`); without EL2 the kernel stays at EL1 as before. `src/arch/aarch64/vmm.rs`
  provides `Vcpu` objects (`VCPU_CREATE`/`VCPU_RUN`/`VCPU_VMWRITE`/`VCPU_VMREAD`/
  `VCPU_GETGPR`/`VCPU_SETGPR`/`VCPU_EXITINFO`/`VCPU_INJECT_IRQ`/`VCPU_SET_TCB`/
  `VCPU_GET_TCB`) using pseudo-VMCS fields (`0x4000` guest PC, `0x4001` PSTATE,
  `0x4100+i` X[i], `0x4200` SP_EL0, `0x4201` SP_EL1). `run()` saves the host
  `HCR_EL2`, sets the guest `HCR_EL2` (`E2H|RW|TWI|TWE|TID3`, `TGE=0`) so EL1
  executes as a guest with its own EL1 register file, enters at EL1, and on a
  trapped `WFI`/`WFE` (EC=1) captures guest GPRs/PC/PSTATE/ESR and advances the
  guest PC past the instruction. ktest runs a real guest (`movz x0,#0x42; wfi;
  movz x0,#0x99; wfi`) and checks the exits and guest X0 across two runs.
  aarch64 timer now reads the real `CNTFRQ_EL0` (QEMU `-cpu max` reports 1 GHz)
  and enables the EL2 physical timer PPI (CNTHP, PPI 26) needed when running at
  EL2 with VHE.
- **aarch64 stage-2 (VTTBR_EL2) Ept object model**: `src/arch/aarch64/stage2.rs`
  implements the aarch64 analogue of the x86 EPT — a 4-level 4 KiB-granule
  stage-2 table (L0..L3, 4 KiB pages and 2 MiB blocks, S2AP read-only/read-write,
  XN, AF, inner-shareable normal memory) with map/unmap/translate and tree
  destroy. It reuses the cross-arch `Ept` object + `EPT_MAP`/`EPT_UNMAP`/
  `EPT_TRANSLATE` capabilities; `VCPU_SET_EPT` stores the validated root and
  `run()` programs `VTTBR_EL2` + sets `HCR_EL2.VM` when a stage-2 table is
  attached. ktest `s2_*` covers 4K/2M map/translate, conflict/unmapped/rights
  refusal and attaching the table to the vCPU.
- **riscv64 G-stage (hgatp Sv39x4) Ept object model**: `src/arch/riscv64/stage2.rs`
  implements the riscv64 analogue of the x86 EPT — a 3-level Sv39x4 G-stage
  table (2048-entry 16 KiB root, 4 KiB pages and 2 MiB megapages, R/W/X/A/D)
  with map/unmap/translate and tree destroy. Reuses the `Ept` object +
  `EPT_MAP`/`EPT_UNMAP`/`EPT_TRANSLATE` capabilities; `VCPU_SET_EPT` stores the
  validated root and `run()` programs `hgatp` (Sv39x4, VMID 0) + `hfence.gvma`
  when attached. ktest `g2_*` covers 4K/2M map/translate, conflict/unmapped/
  rights refusal and attaching the table to the vCPU.
- **riscv64 H-extension VCPU objects**: when the CPU implements the H
  extension (`misa.H`, default on QEMU virt), `src/arch/riscv64/vmm.rs`
  provides `Vcpu` objects with the same pseudo-VMCS fields as aarch64
  (`0x4000` guest PC, `0x4001` PSTATE, `0x4100+i` X[i], `0x4200` guest SP,
  `0x4202` HSTATUS). `run()` saves host M-mode callee-saved registers,
  `mstatus`/`mtvec`/`mscratch`, enters VS-mode (`mstatus.MPP=S|MPV=1`,
  `hstatus`, guest `mepc`), and on a trap from VS-mode (`mcause=10`, ECALL from
  VS-mode) captures guest GPRs/PC/`mcause`/`mtval`, restores the host state and
  advances the guest PC by 4 past the `ecall`. ktest runs a real VS-mode guest
  (`li a0,0x42; ecall; li a0,0x99; ecall`) and checks both exits and guest a0.
  Without the H extension `vcpu_unavailable` passes.
- **aarch64 GICv3 + GICv2**: runtime GIC version probe; on GICv3 the kernel
  drives the distributor/redistributor (group 0, secure) and the ICC_*_EL1
  system registers, routes SPIs via GICD_IROUTER, sends SGIs via
  ICC_SGI0R_EL1, and routes FIQ vector slots to the IRQ handler (GICv3 group 0
  interrupts arrive as FIQ). GICv2 path unchanged; ktest passes on both.
- **Implicit tables are PageTable objects**: the paging walkers on all three
  architectures now register every page-table page they allocate (root and
  intermediate tables built by `VSPACE_MAP`/`new_kernel_space`) as a live
  `PageTable` object (`object::register_pagetable_page`, borrowed/owned by the
  VSpace); destroying the VSpace revokes them
  (`forget_pagetable_pages`). ktest `vspace_pt_split_*` verifies all levels of
  a VSpace mapped via `VSPACE_MAP` are borrowable as PageTable caps with the
  right level and physical address.
- **Explicit PageTable mode for VSpace**: `VSPACE_M_EXPLICIT(20)` puts a VSpace
  in explicit-pagetable mode, in which `VSpace_Map` refuses to allocate
  intermediate tables (returns `u64::MAX` unless the leaf table already
  exists); ring 3 builds the structure with `PageTable` objects and installs
  them via `VSPACE_M_ATTACH_PT(21)` (`arch::attach_table` on all three
  architectures; the attached PageTable becomes borrowed so destroying its cap
  cannot free the VSpace's page). ktest `vspace_explicit_*` verifies refusal
  without tables, the explicit level-1/2/leaf chain, `VSpace_Map` success,
  `PT_AT` matching the attached table, and conflict refusal.
- **VSpace/PageTable split hook**: `VSPACE_M_PT_CAP(19)` mints a borrowed
  PageTable capability for an existing lower table of a VSpace at a level +
  vaddr (destroying the cap does not free the VSpace's table; the VSpace
  remains the owner). `VSPACE_M_PT_AT(18)` on a VSpace capability
  returns the physical address of the page-table page at a requested level
  (0=root..3=PT) covering a vaddr, on all three architectures
  (`arch::pt_table_at`). Ring 3 can now locate and inspect the lower tables
  the kernel built for a VSpace (the explicit PageTable objects above are the
  capability side of the same split).
- **PageTable objects** (seL4-style explicit paging-structure capabilities):
  `src/pagetable.rs` + `ObjType::PageTable`/`ObjKind::PageTable` (kind tag
  19, retypable from Untyped RT=12). A PageTable object owns one zeroed
  table page and exposes `PT_M_SETLEVEL`/`PT_M_LEVEL` (0=root..3=PT),
  `PT_M_PHYS`, `PT_M_MAP` (install a child PageTable at the vaddr-derived
  slot), `PT_M_UNMAP`, `PT_M_ENTRY` (raw 64-bit entry), and `PT_M_INSTALL`
  (install a Frame as a leaf PTE, rights-bounded). The generic VSpace_Map
  path still builds intermediate tables on demand; PageTable objects are the
  explicit mechanism for a VMM/userland that wants to own the paging
  structure (e.g. sharing a lower table between VSpaces). ktest `pt_*` covers
  create/level/phys, parent-child map + entry check, leaf install/unmap,
  child unmap, and READ-only cap refusal on all three architectures.
- **Kernel metadata static pool**: `pmm::init_kernel_pool(1024)` reserves a
  contiguous 4 MiB frame pool at boot for kernel-internal metadata; TCB
  structs, kernel stacks (`alloc_kstack`, `alloc_meta_contiguous`) and
  page-table tables (`paging::alloc_frame`/`alloc_table` on x86_64, aarch64
  and riscv64) allocate from it first (falling back to the PMM when
  exhausted), with `KPOOL_USED`-tracked idempotent return via
  `free_meta_or_frame` (double free ignored; frames in the pool range are
  never handed back to the PMM). `paging::alloc_table` on x86_64 no longer
  panics on PMM exhaustion — it returns a static emergency table instead.
- **VSpace destroy detaches tasks (page-table reuse/UAF fix)**:
  `object::destroy` now calls `sched::detach_vspace(root)` before freeing the
  page-table tree, clearing `cr3` of every task still pointing at that root.
  Previously a task whose VSpace object was destroyed kept a stale `cr3` into
  freed (and, with the metadata pool, immediately reused) page-table frames;
  `unmap_frame_everywhere` walking such a task dereferenced garbage and
  triggered a kernel `#GP`. This was the latent reuse/UAF path exposed when
  page-table frames moved into the pool.
- **Capability-table growth is chunked and bounded** (issue #26): the
  overflow region is a directory of fixed-size 256-slot chunks (`CHUNK_SLOTS`)
  whose pointer array grows geometrically, so growing a table never needs one
  multi-MB contiguous kernel-heap allocation; every allocation uses
  `alloc::alloc::alloc` and checks null, so OOM returns `None`/`false`
  (syscall `u64::MAX`) instead of panicking. The table is capped at
  `MAX_CAP_SLOTS` (262,400 slots), and `OP_UNTYPED_RETYPE` rejects oversized
  batch counts up front. ktest `capgrow_*` covers a high CNode slot, 1200
  derived caps in overflow + revoke, and a 1,000,000-count retype refusal.
- **Boot-untyped ownership guard**: frames inside the boot untyped handed to the
  root task are never returned to the PMM free pool by VSpace teardown
  (`pmm::in_boot_untyped` / `set_boot_untyped_range`), so an untyped-backed
  frame cannot be double-owned by the PMM allocator and the untyped bitmap.
- **aarch64/riscv64 VSpace teardown + probes**: `free_user_space` now walks
  and frees the page-table tree on aarch64 (L0..L3) and riscv64 (L2..L0) —
  leaf frames are never freed (owned by Frame/SharedPage/SharedRegion/Untyped
  objects), only table frames, fixing a table leak on every VSpace destroy;
  `probe_mapping`/`probe_pte` are implemented on both arches.
- **Multi-arch device IRQ delivery**: the DTB `interrupts` property is parsed
  into the platform slot table (`slot_irq`), `Device` caps expose their line
  via `DEVICE_M_IRQ` (12), and `IRQHandler_BindNotification` routes the line
  through the platform controller: x86 IOAPIC GSI -> vector 0x40+gsi, aarch64
  GICv2 SPI enable (`gic_route`) with SPI delivery to the bound Notification in
  `irq_handler_arm`, riscv64 PLIC (`src/arch/riscv64/plic.rs`) enable/claim/
  complete with machine-external-interrupt (MEI) delivery.
- **riscv64 SBI timer/IPI**: new `src/arch/riscv64/sbi.rs` — runtime SBI
  probe (`sbi_get_spec_version` EID 0x10; under QEMU `-bios none` the M-mode
  `ecall` traps to the kernel's own vector with mcause=11 and the probe guard
  records "unavailable" without faulting). When OpenSBI (or another SBI
  firmware) is present, the timer uses `sbi_set_timer` (EID 0x54494D45) and
  IPIs use `sbi_send_ipi` (EID 0x735049), and the trap handler services the
  supervisor timer interrupt (STI, cause 5) in addition to MTI; otherwise the
  existing M-mode CLINT `mtimecmp`/MSIP path is used unchanged.
- **SMMU / riscv64 IOMMU hardware programming**: the device-tree topology
  parser records the platform IOMMU node (`arm,smmu-v3`/`arm,smmu-v2`,
  `riscv,iommu`/`sifive,iommu` base); `IOMMU_M_PLATFORM` now maps the unit's
  registers and programs them (an optional unit-base override argument lets
  platforms without a node and ktest on a scratch page exercise the same
  register path): aarch64 SMMUv3 writes `SMMU_CR0=0`,
  `STRTAB_BASE` (stream table PA, 64-byte aligned), `STRTAB_BASE_CFG` (linear,
  64 entries) and `SMMU_CR0=SMMUEN|EVENTQEN|CMDQEN`; riscv64 writes the
  context-table base register. With no IOMMU node (QEMU virt without
  `-device arm-smmuv3`) it returns 0 and only the software STE/context tables
  are built.
- **aarch64 / riscv64 platform topology from the device tree** (the ARM/RISC-V
  ACPI-equivalent platform tables): new `src/arch/{aarch64,riscv64}/acpi.rs`
  walks the DTB with a node stack and exposes the same `Topology` /
  `probe_topology` / `topo_count` / `topo_ids` / `topo_lapic_base` /
  `parse_dmar` API as x86 ACPI: CPU count + ids (`cpu@N` reg), GIC/PLIC
  distributor base, UART, RTC and PSCI node addresses, logged at boot
  (`DT: cpus=2 gicd=...`). Shared core code now sees a uniform topology API
  across x86 (ACPI MADT/DMAR) and aarch64/riscv64 (device tree).
- **aarch64 / riscv64 IOMMU DMA domains**: `src/arch/aarch64/iommu.rs`
  (SMMUv3-style STE table per StreamID + stage-2 I/O page tables) and
  `src/arch/riscv64/iommu.rs` (context table per device id + Sv39x4 G-stage
  I/O page tables) implement the `Iommu` capability object on both
  architectures with `IOMMU_MAP/UNMAP/TRANSLATE/ATTACH/CONTEXT/PLATFORM`.
  ktest `aio_*` / `rio_*` cover map/translate, StreamID/device attach +
  context read-back, unmap, and READ-only attach refusal.
- **IOMMU platform wiring**: x86_64 ACPI **DMAR** parsing (`acpi::parse_dmar`,
  DRHD remapping units + device-scope count, logged at boot) and VT-d
  **root/context entries** for the `Iommu` object (`IOMMU_M_ATTACH` builds the
  root entry for the device's bus + context entry with the domain's
  second-level root PA, AW=4-level; `IOMMU_M_CONTEXT` reads it back;
  `IOMMU_M_PLATFORM` programs the DMAR unit's root-table register and enables
  translation, returning 0 on platforms without a DMAR unit such as QEMU
  microvm). ktest `iommu_attach_device` / `iommu_context_present` /
  `iommu_context_other_bus_absent` / `iommu_attach_ro_refused` /
  `iommu_platform_attach` cover the wiring.
- **IOMMU / DMA domain objects** (seL4/NOVA DMA object): `src/arch/x86_64/iommu.rs`
  kernel-owned 4-level I/O page tables (VT-d second-level layout, 4 KiB /
  2 MiB leaves, R/W/X, conflict+alignment checks, translate, tree free);
  `ObjType::Iommu` / `ObjKind::Iommu` (kind tag 18, retypable RT=11) with
  `IOMMU_MAP`/`IOMMU_UNMAP`/`IOMMU_TRANSLATE` (WRITE/READ cap checks) so a
  device can only DMA within its domain's mapped HPAs.

## Remaining (not yet done)
- Real hardware validation of the platform IOMMU register path (SMMUv3/riscv
  IOMMU) and ACPI IORT on ARM servers: QEMU virt/microvm has no emulated
  IOMMU, so the register programming is verified on a scratch MMIO page in
  ktest (`iommu_plat_*`, `aio_plat_*`, `rio_plat_*`).
- Follow-up engineering/ABI plan: see `docs/next-plan.md` (structured error
  codes, module split, per-thread CSpace, notification badge, Root cap split,
  Untyped_Retype destination).
- easyrt/server migration to the new bootinfo + Root-cap ABI: easyrt is done
  (`easy-os-easyrt` branch `sel4-align`); `easy-os-servers` still needs the
  adaptations tracked in kernel issue #27.

## Stage 5: aarch64/riscv64 isolation notes

- **aarch64 PAN/SMAP-class isolation**: the full kernel enables `SCTLR_EL1.PAN`
  together with `SCTLR_EL1.SPAN=0` when `ID_AA64MMFR1_EL1.PAN` is non-zero
  (`src/arch/aarch64/entry.rs`, `mmu_on_root`). The kernel never dereferences a
  user virtual address directly: every user copy goes through
  `probe_user_paddr` + an explicit physical (identity-mapped) load/store, so
  privileged accesses to EL0 pages now fault on PAN-capable CPUs. On CPUs
  without FEAT_PAN the same property rests on the page-table U/S bit and the
  physical-alias copy path; `UAO` is not enabled (the kernel has no
  unprivileged-access window).
- **riscv64 S-mode / PMP / SBI boundary**: the full kernel runs in S-mode only
  under firmware (OpenSBI) and in M-mode with `-bios none`. The SBI client
  (`src/arch/riscv64/sbi.rs`) probes for `sbi_get_spec_version` at boot; when
  present, timer/IPI programming goes through `sbi_set_timer`/`sbi_send_ipi`,
  otherwise the kernel programs the CLINT directly. The M-mode path assumes the
  kernel has full physical access (no PMP lockdown); a supervisor-only
  deployment must have firmware configure PMP so kernel data/MMIO are in an
  allowed region and user memory is only reachable through the MMU. Timer/IPI
  and virtualization (H-extension) tests run in the `-bios none` M-mode path on
  QEMU virt; S-mode + OpenSBI is limited to the SBI-available boot path and has
  no PMP sandboxing of its own.
