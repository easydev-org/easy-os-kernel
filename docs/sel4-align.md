# seL4 alignment status (release v0.0.1, branch `main`)

Formal verification is out of scope; this document tracks functional /
authority-model alignment with seL4 in the kernel repository, verified by
`ktest` on all three targets and `easyrt/tests/abi_check.py`.

| target | accelerator | ktest (current) |
|---|---|---|
| x86_64 | KVM | 899 PASS / 0 FAIL |
| aarch64 | TCG (virt, secure=on) | 746 PASS / 0 FAIL |
| riscv64 | TCG (virt) | 733 PASS / 0 FAIL |

The authoritative current state is the source tree; audit history and the
remaining fix list live on the `sel4-ref-audit` branch:
`docs/sel4-kernel-audit.md` (older) and `docs/sel4-align-fix-plan.md` (newer,
full re-audit of `e3b97184` with fix priority P0–P3). `docs/sel4-beyond-seL4.md`
(on `sel4-ref-audit`) lists deliberate extensions.

## Implemented model

### ABI / entry
- seL4 system call numbers: `Call -1`, `ReplyRecv -2`, `NBSendRecv -3`,
  `NBSendWait -4`, `Send -5`, `NBSend -6`, `Recv -7`, `NBRecv -8`, `Wait -9`,
  `NBWait -10`, `Yield -11`, debug syscalls `-12..-20`, `VMEnter -32`,
  `SetTLSBase -33` (`abi/src/abi_consts.rs`).
- MCS round-robin (`period == 0`) head/tail refill charging is implemented
  (`sc_round_robin_charge`; seL4 `isRoundRobin` in `chargeBudget`/
  `commitTime`); the boot SC uses the 5 ms `BOOT_THREAD_TIME_SLICE` and
  rotates on timer ticks.
- `ReplyRecv`, `NBSendRecv`, `NBSendWait` are MCS two-phase invocations
  (`first_phase=true`): the reply/nbsend phase is a non-blocking first phase
  and the receive phase always follows.
- Invocation labels follow the seL4 XML ordering: API labels 1..38, x86_64
  `sel4_arch` 39..42 (PDPT Map/Unmap, VCPU Read/WriteMSR), x86 `arch` 43..77
  (PD/PT/IOPT/Page/ASID/IOPort/IOAPIC/MSI/TCBSetEPTRoot/VCPU/EPT), aarch64
  `sel4_arch` 39..43 + `arch` 44..64, riscv `arch` 39..46
  (`abi/src/abi_invocation.rs`). `easyrt/tests/abi_check.py` checks the table
  and the kernel/easyrt shared source.
- Per-thread IPC buffer: 1024 bytes at the address supplied by
  `TCB_SetIPCBuffer` (root task gets the kernel-selected `BootInfo.ipcBuffer`,
  `IPC_BUF_VA` on x86/aarch64 = `0x80_3000_0000`, riscv = `0x23_1000_0000`);
  tasks sharing a VSpace get distinct VAs derived from the TCB handle
  (`IPC_BUF_VA + ((handle >> 12) & 0xff) * 4096`; ring 3 supplies its own
  address via `TCB_SetIPCBuffer`).
- MessageInfo/MR/IPC buffer layout per `libsel4` (word 0 msgInfo, words 2..9
  MR0..7, words 14..21 extraCaps CPtrs, word 22 receive badge).

### Boot / initial CSpace
- BootInfo follows seL4: header words `extraLen, nodeID, numNodes,
  numIOPTLevels, ipcBuffer, empty(2), sharedFrames(2), userImageFrames(2),
  userImagePaging(2), ioSpaceCaps(2), extraBIPages(2),
  initThreadCNodeSizeBits, initThreadDomain, schedControl(2), untyped(2),
  untypedList(2*N)`. Extra platform chunks: x86 ACPI RSDP (id 3) + TSC freq
  (id 5); aarch64/riscv full FDT (id 6). Extra BootInfo region is a
  power-of-two page run (`extraBIPages`) mapped after the BootInfo frame.
- Initial slots (seL4 `RootCNodeCapSlots`): 1 TCB, 2 CNode, 3 VSpace,
  4 IRQControl, 5 ASIDControl, 6 ASIDPool, 7 IOPortControl,
  8 master IOSpace (when a DMAR IOMMU exists), 9 BootInfo frame, 10 IPC
  buffer frame, 11 Domain, 14 SchedContext, first free 16.
- Root task memory: free RAM as power-of-two boot untypeds; platform MMIO as
  power-of-two device untypeds (4 KiB-granular slot windows are handed out as
  4 KiB device untypeds). The boot payload (`easyos_payload=pa:size` cmdline
  or initrd archive) is NOT a BootInfo extension; seL4 BootInfo has no payload
  chunk. The root task ELF is the standard boot module / initrd; service
  images and rootfs live on a virtio-blk disk. (Removed: `EASY_BOOTINFO_PAYLOAD (0x1000)`
  extra chunk with one Frame cap per page.
- Device untypeds may only be retyped into Frames (or a child Untyped).

### Objects, CNode, lifecycle
- Objects: Untyped, Endpoint, Notification, TCB, CNode, SchedContext, Reply,
  IRQHandler, IRQControl, Domain, ASIDControl, ASIDPool, VSpace, PageTable
  (x86 PDPT/PD/PT), Frame, Vcpu (x86/aarch64; riscv has no VCPU type),
  IoPort, IoPortControl, IOSpace, IoPageTable, EPT PML4/PDPT/PD/PT.
- `CNode_Copy/Mint/Move/Mutate/Rotate`, `CNode_Revoke` (derivation subtree),
  `CNode_Delete` (one cell only); deleting the last cap of a TCB/CNode
  creates a zombie and reduces its embedded entries; deleting the last
  Untyped cap does not revoke its children (only `CNode_Revoke` does, and it
  recurses into child untypeds without an object-count cap).
- Untyped retype uses the seL4 signature; a Typed device untyped is marked
  full when turned into an ASIDPool; ASID table registration and per-ASID
  map type (VSpace/EPT) are tracked.
- Frames/PageTables/VSpace use seL4 map/unmap semantics: `Page_Map/Unmap`,
  x86 `PDPT/PD/PT Map/Unmap` (vaddr masked to the table span, final-cap
  check on Unmap), `Page_MapIO`, `Page_MapEPT`, EPT table Map/Unmap (label
  must match table kind, final-cap check), `Page_GetAddress`.
- VCPU: x86 `SetTCB/ReadModify VMCS/Enable/DisableIOPort/WriteRegisters/
  Read/WriteMSR` with seL4 whitelists and error codes; I/O bitmap defaults
  to all-trap. aarch64 `SetTCB/InjectIRQ/ReadReg/WriteReg/AckVPPI` use the
  `seL4_VCPUReg` enum and vGIC list-register state; stage-2 programs
  `VTTBR_EL2` and `VTCR_EL2`.
- IOPort capabilities enforce their `[first,last]` port range and share the
  global allocated-port bitmap; the final cap deletion frees the range and
  re-traps it on all VCPUs.
- IOSpace `CapData` carries domainID + bus/dev/fun (rid); `X86IOPageTableMap`
  installs the context root or a second-level table and Unmap clears it.

### IPC
- Endpoint send/recv/call/reply, notification signal/wait with badge,
  capability transfer (`extraCaps`/`capsUnwrapped`), reply objects with a
  per-Call call sequence and reply chain (`reply_prev/reply_next`),
  MCS scheduling-context donation/return, fault delivery (CapFault,
  UnknownSyscall, UserException, VMFault, Timeout) and fault reply register
  restoration (including the `TimeoutReply` context).
- Blocking endpoint receive with a bound notification returns an SC donated
  through that notification (seL4 `maybeReturnSchedContext`).

### Scheduling / MCS / SMP
- MCS scheduling contexts: budget/period in microseconds, seL4 refill queue
  and `refill_new`/`refill_update`, round-robin represented as period 0,
  `SchedControl_ConfigureFlags` (preserve-bandwidth `refill_update` for an
  active runnable SC, `scCore` migration), `SchedContext Bind/Unbind/
  UnbindObject/Consumed/YieldTo`, timeout faults to the TCB timeout endpoint.
  The SC object's in-untyped refill circular queue is the authority for
  scheduling: the scheduler mirrors the head each tick (`sc_refill_advance`),
  `refill_budget_check` charges the elapsed tick into the queue
  (`sc_refill_charge`), a thread is postponed when the head is not ready or
  insufficient (`sc_thread_pickable`), `Yield` consumes the whole head refill
  (`chargeBudget(head.rAmount, false)`), and a replenished refill makes the
  postponed thread pickable again (ktest `mcs_refill_*`). `refill_unblock_check`
  runs on every wake path (endpoint send/receive, reply transfer, SC bind,
  resume, notification donation), and `SchedContext Bind/Unbind/UnbindObject`
  clean up pending yield-to and reply objects (`schedContext_unbindReply`).
  `SetFlags` and `SchedContext_Consumed` leave the caller Running (seL4
  `invokeSetFlags`/`invokeSchedContext_Consumed`). `Untyped_Retype` checks
  `userObjSize >= 64` before computing the object size (seL4
  `decodeUntypedInvocation` order); `X86IOPageTableMap` reads the PCI
  requestor id / domain id from the IOSpace capability's CapData fields
  (`io_space_pci_device`/`io_space_domain_id`, seL4 `cap_io_space_cap`).
- Per-core run queues, `pref_cpu` affinity with migration and cross-core
  reschedule IPIs, remote TCB stall (`remote_stall`) and synchronous TLB
  shootdown, domain schedule/tick on all cores.
- APs run their own scheduler loop; BSP idles when only remote cores have
  work.

### IRQ
- x86: IOAPIC controller semantics (`IRQIssueIRQHandler` is
  `IllegalOperation`; IOAPIC/MSI variants take the libsel4 argument layout;
  MSI records bus/dev/func/handle), IOAPIC pin routing/mask/unmask,
  AckIRQ unmasks the redirection entry.
- aarch64: `ARMIRQIssueIRQHandlerTrigger/TriggerCore` (PPI requires
  TriggerCore, GICD_ICFGR trigger setup), GICv2/v3 init and EOI.
- riscv: `RISCVIRQIssueIRQHandlerTrigger`, PLIC claim/complete (AckIRQ
  completes the source).
- Virtualization / IOMMU / cache maintenance: VT-x VMXON is per-core with
  reference counting; EPT memory type from VMAttributes; VT-d-style I/O page
  tables (the boot IOMMU domain programs the DMAR remapping unit at boot via
  `platform_attach_at`, seL4 `vtd_init`); aarch64 `ARMVSpaceClean/Invalidate`
  resolve the VA and operate on the mapped frame's physical address (silent
  no-op when unmapped, RangeError when crossing a 4 KiB page). Stage-2 TLB is
  flushed on map/unmap/destroy. aarch64 `VPPIEvent` masks the virtual timer
  PPI (27) and records `vppi_masked`; `VCPU_AckVPPI` clears it and unmasks
  the GIC line (GICv3 redistributor for PPIs, seL4 `maskInterrupt`).
  `VGICMaintenance` clears the EOIIRQEN bit of the LR reported by GICH_EISR
  and syncs the VCPU shadow LR; `receiveIPC` cancels an unexecuted reply
  object owned by a TCB blocked on reply or receive. x86 `VCPU_ReadMSR`
  returns `IA32_VMX_MISC` (0x485) on VT-x hosts; notification SC donation
  (`receiveSignal`/`sendSignal` active path) performs `refill_unblock_check`
  for a donated sporadic SC; `SYS_DEBUG_SEND_IPI`
  (aarch64 `send_sgi` for SGI 0..15, other arches halt as seL4's
  `handle_SysDebugSendIPI`); `SYS_DEBUG_PUT_CHAR/HALT`
  fault as unknown syscalls when `PRINTING` is compiled out. x86
  `PageTable`/`PageDirectory`/`PDPT Map` checks only the parent slot at that
  level (seL4 `lookupPDPTSlot`/`lookupPDSlot`) instead of the whole leaf walk;
  EPT PML4 destruction frees its ASID slot (`deleteEPTASID`); `YieldTo`
  implements seL4 `tcbYieldTo`/`scYieldFrom` and completes the yield when the
  target SC is switched in (`schedContext_completeYieldTo`); `SchedControl`
  `RangeError` uses the microsecond `MIN_BUDGET_US` field. `completeSignal`
  performs the post-donation `refill_unblock_check` for a donated sporadic SC
  that is not the current SC (seL4 `completeSignal`); x86 `VCPU_ReadVMCS`
  loads the VMCS before reading (seL4 `invokeReadVMCS` requires a loaded
  VMCS, with the four cached fields read from the Vcpu shadow).

### Residual audit items (closure status)
All code-level items of the audit fix-plan are closed; the per-item matrix
(commit / code location for A5-A70, B17-B26) lives in the
`sel4-ref-audit` branch verification log. The only remaining entries are
boundaries, not open code work:
- **VT-d real-hardware validation (A61)**: environment-blocked (no DMAR
  machine here; QEMU has no DMAR path). DMAR parsing, `platform_attach_at`,
  IOSpace and IO page-table objects are implemented and covered by the
  non-DMAR QEMU path (`numIOPTLevels = 0`).
- **riscv virtualization**: design boundary (seL4 riscv has no VCPU object;
  `stage2`/`vmm` are internal mechanisms with no ring-3 path).
- **Kernel boot mappings (X1-5/X1-6)**: platform boundary (`map_page_alloc` is
  used for kernel image/BootInfo/IPC buffer/device MMIO, as seL4 builds kernel
  mappings at boot; every user-visible mapping/PageTable is untyped + explicit).
- **Scheduler tid -> TCB vector**: a tid index (seL4 TCB pointer lookups), not
  an object directory; object identity/metadata live in the in-object `Entry`.

### Audit checklist (repeatable; P3.4)

Every entry is asserted in `ktest` (`tests/audit.rs::run_invariants`, names
`inv1_*`..`inv12_*`) so a semantic change is re-checked by the three-arch
ktest regression. Mapping checklist item -> seL4 source -> ktest name:

| # | Invariant | seL4 reference | ktest names |
|---|---|---|---|
| INV1 | CNode_Delete frees the slot; a later Mint into the freed slot succeeds | `cspace.c deleteCap` / `cteDelete` | `inv1_ep_create`..`inv1_reuse_slot` |
| INV2 | CNode_Revoke removes all descendants; the source cap survives | `cspace.c cteRevoke` | `inv2_copy`, `inv2_revoke`, `inv2_descendant_revoked`, `inv2_source_survives` |
| INV3 | Notification send delivers the sender's badge (Mint badge) | `notification.c sendSignal` | `inv3_ntfn_badge_delivered` |
| INV4 | Notification Active state ORs badges of concurrent signals; Wait clears | `notification.c` (ntfnBoundTCB / badge OR) | `inv4_ntfn_badge_or` |
| INV5 | Untyped: deleting the last cap resets the free index; retype reuses the region | `untyped.c resetUntypedCap` | `inv5_retype_a`..`inv5_retype_b_after_reset` |
| INV6 | TCB suspend is idempotent; resume returns success | `tcb.c suspend/resume` | `inv6_suspend`, `inv6_suspend_twice`, `inv6_resume` |
| INV7 | SchedContext_Consumed of an unbound SC is 0 (no tick charged) | `schedcontext.c invokeSchedContext_Consumed` | `inv7_consumed_zero` |
| INV8 | Frame map -> unmap -> remap at the same VA cycle | `vspace.c unmapPage / mapPage` | `inv8_map`, `inv8_unmap`, `inv8_remap` |
| INV9 | VSpace ASID assign/delete/reassign lifecycle | `vspace.c deleteASID / assignASID` | `inv9_vspace_create`..`inv9_vspace_delete2` |
| INV10 | TCB register context write/read round-trip | `tcb.c invokeTCB_WriteRegisters/ReadRegisters` | `inv10_write_reg`, `inv10_read_reg` |
| INV11 | SchedContext bind/unbind notification object | `schedcontext.c schedContext_bind/unbind` | `inv11_sc_bind`, `inv11_sc_unbind` |
| INV12 | Cap copy with reduced rights keeps the cap (identify succeeds) | `cspace.c cteInsert/mint` | `inv12_copy_ro`, `inv12_copy_ro_identify` |

The checklist is a living document: a new semantic alignment adds its seL4
reference + ktest name here and in `run_invariants`.

### Remaining known defects (to align with seL4)
- Explicit PageTable model implemented on all three architectures: ring-3
  `Page_Map` never allocates intermediate tables and returns `FailedLookup`
  (`MR0=0 wasSource`, `MR1=LUF_MISSING_CAPABILITY+1`, `MR2=bitsLeft`) when the
  leaf table path is missing; `PageTable Map` installs retyped PageTable
  objects (x86 PDPT/PD/PT, aarch64 auto-level L1/L2/L3, riscv auto-level
  L1/L0) and VSpace roots retyped from untyped are initialised in-place with
  the shared kernel mappings (`init_vspace_root`, seL4 `copyGlobalMappings`).
- Kernel-internal/boot mappings (kernel image, BootInfo, IPC buffers, device
  MMIO) use a kernel-side `map_page_alloc` that may allocate intermediate
  tables from the PMM. This is the documented platform boundary (X1-5/X1-6):
  these mappings are created before/outside the untyped capability model
  (seL4 builds its kernel mappings at boot too, via `create_global_mappings` /
  `map_kernel_frame` from the boot memory map); every user-visible mapping and
  page-table object is retyped from untyped and installed explicitly with
  PageTable Map. Kernel stacks are per-CPU static stacks like seL4's
  `kernel_stack_alloc[MAX_NUM_NODES]` (there is no per-task 32 KiB kernel
  stack: user context lives in the TCB and `return_to_user()` restores it).
  In seL4 the VCPU object page holds VMCS/IO bitmap/FPU/host stack, and all
  kernel metadata is carved from untyped. Aligned: x86 VCPU state (VMCS,
  I/O bitmap, FPU/XSAVE area, host exit stack and the `Vcpu` struct) lives
  inside the 16 KiB VCPU object memory (the MSR bitmap is the shared
  kernel-wide static page as in seL4); aarch64 VCPU state (`Vcpu`: GPRs, EL1
  system regs, vGIC list registers, host EL1 save area) lives inside the 4 KiB
  VCPU object memory. The kernel Entry pool and the global object
  registries have been eliminated: all object metadata lives in the object's
  own untyped memory (TCB/VSpace/VCPU/Notification/SchedContext/Endpoint/
  Reply state + in-object `Entry`), in the capability itself (Frame/PageTable/
  IOPort/IOSpace/EPT mapping fields), or in the per-type kernel tables that
  seL4 itself keeps (the IRQ state table, the ASID table, the `asid_map_t`
  array inside the ASID pool object, and the PMM's boot-untyped ranges).
- Object/side-table convergence (largely completed; the remaining notes
  below record the history). `Cap` is now the seL4 16-byte `cap_t` tagged
  union (two words, 5-bit `capType` in bits 59..63) with a 16-byte
  `mdb_node_t` (`prev/next/revocable/firstBadged`), so `cte_t` is 32 bytes =
  `1 << seL4_SlotBits`; CNode slot arrays live in the CNode's untyped memory
  (`2^(radix+SlotBits)` bytes, compile-time asserted) and TCB embedded
  CNode slots + kernel state (`TcbObjectState` right after `cte_t[16]`)
  live in the TCB's untyped memory. No standalone scheduler `Task`
  allocation exists: every thread's `tcb_t` is the TCB object's in-memory
  state (tid 0 and detached slots map to static read-only Task state). The
  TCB object is authoritative for the thread fields (regs/TLS/FPU/space/
  entry/stack/prio/mcp/domain/flags/fault/lookup-fault/bound_ntfn/SC/tid/
  vcpu/ept, IPC blocking/call state and seL4 `tcbState`). Object ids are
  the identity-mapped `Entry` addresses (seL4 object-pointer model) with an
  O(1) page-frame -> slab map. CNode/CNode refill/revoke follow seL4's
  MDB list (`cteInsert`, `cteMove`, `cteSwap`, `emptySlot`, `isMDBParentOf`,
  `cteRevoke`, `isFinalCapability`). `Entry` per-type state is split into
  `EpState`/`NtfnState`/`ScState`/`VsState`/`ReplyState`/`FrameState`/
  `TableState`/`IrqHandlerState`/`AsidPoolState`. There is no Entry pool and
  no boot-reserved Entry region: each object's 32-byte `Entry` lives in its
  own untyped memory (validated by its magic), object ids are the Entry
  addresses, and live objects are linked through the intrusive `next_live`
  list. No PMM slab list or page-frame hash map is kept. seL4 `endpoint_t` (16 B),
  `notification_t` (MCS, 64 B) and `reply_t` (32 B) state live in the
  object's own untyped memory (Entry.frame), with compile-time size asserts;
  the Entry copies are fallbacks only for kernel-created objects without
  untyped backing. `sched_context_t` + its refill queue live in the SC
  object's untyped memory (core at base, refills after it; asserts: core <=
  seL4 96 B, core+2 refills <= 1<<MinSchedContextBits), and an ASID pool
  created by `ASIDControlMakePool` lives in the caller's 4 KiB untyped page
  (`asid_pool_t`). The stale-reply call-sequence counter is gone: reply
  matching uses the reply's `replyTCBPtr` and the caller's pending-reply
  back-pointer (`do_reply_transfer`), as in seL4 (the `call_seq` field was
  removed from the TCB/scheduler task state as well). Frame/PageTable/EPT/IOPageTable mapping metadata
  (isMapped/mappedASID/mappedAddress/level/IOASID) lives only in the
  capabilities, as in seL4; the Entry side-table copies (`TableState`,
  `FrameState.refs`) are gone and `finalise_cap` detaches mappings from the
  capability's own fields (`Arch_finaliseCap`). The IRQ state (irq number,
  IOAPIC pin/MSI routing, trigger) corresponds to seL4's kernel-global
  `x86KSIRQState[]`/`intStateIRQTable`, not to per-object memory. Remaining:
  the global object directory no longer exists: every live Entry-backed
  object is linked into an intrusive live-object list through its own in-object
  `Entry::next_live`, and object ids are the Entry addresses themselves
  (validated by the Entry's magic). The scheduler keeps no mirror copy of
  thread state and no task table: `Task` is `TcbObjectState` (one struct), a
  thread handle is the kernel pointer (`tcb_t*`) of the TCB object's own
  in-memory state (0 = idle/none, seL4 `tcb_t*`), and every thread (including
  the root task: `sched::spawn` creates its TCB object first and
  `grant_root_caps` reuses it) is identified by that handle; thread iteration
  walks the live TCB objects. No standalone scheduler `Task` memory is
  allocated.
  `Entry` no longer carries copies of Endpoint/Notification/Reply/
  SchedContext state, the notification bound TCB (seL4 `ntfnBoundTCB`) or the
  VCPU bound TCB: those all resolve from the object's own untyped memory /
  VCPU state. IRQ handler state (line ownership, bound notification, IOAPIC
  pin / MSI routing, trigger mode) is the kernel-global IRQ table, matching
  seL4 `x86KSIRQState[]`/`intStateIRQTable`, not `Entry` fields. The ASID
  pool's 512-entry `asid_map_t` array lives in the pool object's untyped page
  (`asid_pool_t`), the pool base ASID in the ASID table (`x86KSASIDTable`),
  and the I/O port range comes from the `io_port_cap` fields; `Entry.asid`
  is gone. The VSpace TLB generation, canonical PCID, per-core TLB bitmap
  and assigned ASID live in the VSpace root page's reserved upper entries
  (seL4 `tlb_bitmap_init`/`tlb_bitmap_set` model); `Entry.vs` is gone.
  TCB, VSpace, VCPU, Notification and SchedContext objects carry their own
  bookkeeping `Entry` record inside their untyped memory: TCB in the last
  64 bytes of the TCB page (`tcb_entry_offset()`), VSpace in root-page
  reserved entries 496..503 (`VSPACE_ENTRY_OFF`, walkers stop at entry 256),
  VCPU in the last 64 bytes of the VCPU page (`VCPU_ENTRY_OFF`), Notification
  at offset 32 of its 64-byte page (32 B state + Entry), SchedContext in the
  last 32 bytes of its page (refill capacity reserves the tail). `Entry` is
  a 32-byte `repr(C)` record (`magic/live/ty/device/next_live/frame/mmio_len`).
  There is no object directory side table, no slot pointer vector and no
  Entry-address hash: `idx(id)` validates the magic and `live` flag at the
  Entry address itself, and live objects are enumerated by walking the
  intrusive `next_live` list rooted at `ENTRY_LIST_HEAD`. Finalisation clears
  magic/live and unlinks the Entry so a stale pointer cannot alias reused
  memory. `ScState` is sized to 64 bytes so the minimum 128-byte SC object
  still fits its core, two minimum refills and the Entry record. Untyped ownership is derived (`entry_from_untyped`): Untyped
  objects always, and other types when their backing page is not in the
  kernel metadata pool (`pmm::in_kernel_meta`). Untyped ownership
  is tracked purely by the capability MDB: `Untyped_Retype` inserts each new
  object cap as an MDB child of the invoking untyped cap (`cteInsert_new`,
  seL4 `createNewObjects -> insertNewCap`) and `ensureNoChildren` is tested on
  the cap slot; `CNode_Revoke` on an untyped walks the MDB derivation subtree
  and finalises descendants whose last cap is removed (free index reset
  lazily by the next retype). `Entry` no longer carries
  `untyped_parent`/`untyped_children`, and `FrameState` is folded into the
  flat `Entry` record (`mmio_len` carries the frame size / PageTable level /
  VCPU size, `device` the MMIO flag). CNode capability tables are no longer
  embedded in `Entry`: a CNode's `cte_t` array lives in the CNode's untyped
  memory, its radix is carried by the capability, and the kernel keeps only a
  derived `CapTable` view cache validated against the object's Entry (no
  descriptor map). Untyped objects have no `Entry` at all: an untyped object
  is the memory region itself (id = region base, as in seL4), with
  size/device/allocated state tracked by the capability and its MDB children
  (no kernel-global untyped table). Frame, PageTable, ASID pool, Endpoint,
  Reply, CNode, IoPort, IOSpace, EPT and I/O page-table objects are
  self-describing: their object id is the physical page / table page / pool
  page / untyped memory address (or the IRQ line for IrqHandler / a tagged
  id for IoPort), mapping metadata lives in the capability itself
  (seL4 `Arch_finaliseCap`), and wait queues / `reply_t` are read directly
  from object memory. The kernel Entry pool has been eliminated, and so has
  the object directory: live Entry-backed objects form an intrusive list
  through `Entry::next_live` in their own untyped memory, and
  `init_object_table` reserves nothing.
- (removed) `easyos_payload` / `EASY_BOOTINFO_PAYLOAD` boot chunk (seL4-legal extra
  BootInfo chunk, platform extension).
- (removed) scheduler task table `TASKS_VEC` (see "object registries" above);
  thread handles are `tcb_t*` pointers, as in seL4.
- x86 VMM MSR switching follows seL4's manual `wrmsr` mechanism (neither
  seL4 nor easyos uses VMCS MSR load/store lists): guest `STAR/LSTAR/CSTAR/
  FMASK` and `KERNEL_GS_BASE` are written unconditionally before entry, and
  the host's fixed syscall MSRs are restored after exit via
  `cpu::restore_host_syscall_msrs` (seL4 `vcpu_restore_host_msrs` ->
  `init_syscall_msrs`). Guest MSR shadows (`VCPU Read/WriteMSR`) remain the
  VCPU state, as in seL4 `syscall_registers`. EFER.LMA/IA32E reconciliation
  is VMM policy (not done in the kernel); nested-KVM compatibility is limited
  to platform quirks in the ring-3 VMM.
- `riscv64` stage2/vmm helpers exist as internal modules without a ring-3
  VCPU object (seL4 riscv has no VCPU type).
- aarch64 VCPU fault delivery: VGICMaintenance/VCPUFault/VPPIEvent fault
  types, their MR layouts and reply handling are implemented; a thread bound
  to a VCPU (VCPU_SetTCB) enters its guest on activation
  (`return_to_user_core`: `vmm::run`, matching seL4 `Arch_switchToThread` ->
  `vcpu_switch`), and `exit_fault` classifies ESR_EL2 aborts into
  VMFault/VCPUFault delivered to the fault endpoint (`handleVCPUFault` ->
  `seL4_Fault_VCPUFault_new(hsr)` -> `handleFault`). `_start` accepts both
  EL3 (secure=on) and EL2 (`-machine virt,virtualization=on`, VHE host). VCPU
  save/restore covers the full seL4 `seL4_VCPURegSaveRange` (CPACR, CSSELR,
  AFSR0/1, PAR, CNTVOFF, VMPIDR_EL2 in addition to SCTLR/TCR/TTBR/MAIR/
  AMAIR/CIDR/ESR/FAR/VBAR/TPIDR_EL1/CNTV_CTL/CNTV_CVAL/CNTKCTL_EL1);
  `ARMVSpaceClean/Invalidate` checks `isValidNativeRoot` (mapped VSpace cap)
  before ASID lookup as in seL4; `ensure_task_for_tcb` mirrors the TCB's
  bound VCPU into the scheduler task.
- `SYS_DEBUG_SNAPSHOT` dumps the kernel objects and per-TCB capability map in
  capDL text format (`[capdl] objects { } / caps { }`), matching seL4
  `debug_capDL`.
- Reference configuration parity: `CONFIG_KERNEL_MCS=y`, `SMP=y`, `IOMMU=y`,
  `VTX=y`, `X86_64_VTX_64BIT_GUESTS=y`, `ARM_HYPERVISOR=y`, `DEBUG_BUILD=y`,
  `PRINTING=y`, `SET_TLS_BASE_SELF=y`; `HARDWARE_DEBUG_API=n`,
  `ALLOW_SMC_CALLS=n` (the `ARMSMCCall` label 43 is retained per the seL4
  XML, but no `smc_cap` is exposed, matching the reference config),
  `ARM_SMMU=n`, `TK1_SMMU=n`, `BENCHMARKS=n`, `DANGEROUS=n`. The root task's
  boot scheduling context is configured like seL4 `create_initial_thread` ->
  `configure_sched_context(sc, usToTicks(CONFIG_BOOT_THREAD_TIME_SLICE *
  US_IN_MS))`: a round-robin SC (`period == 0`) with the 5 ms boot time slice
  (`us_to_ticks(5*1000)` = 1 tick at the 100 Hz timer tick). Round-robin
  charging follows seL4 `chargeBudget`/`endTimeslice`: each tick moves budget
  from the head refill to the tail and, once the head has less than
  `MIN_BUDGET` left (seL4's `refill_sufficient(head, 0)`), the running thread
  is appended to the back of its priority queue (`SCHED_APPEND_CURRENT_TCB`)
  and the scheduler is asked to reschedule.

## Tests
- `bash ktest/build.sh x86_64` (KVM), `aarch64` (TCG), `riscv64` (TCG):
  self-contained root task covering bootinfo/BootInfo caps, CNode/cap
  lifecycle/untyped semantics, endpoint/notification IPC, TCB/SC/MCS,
  task spawn, VSpace/PageTable/VSpace cache, VTX/EPT/IOMMU/IOPort/VCPU,
  SMP affinity, error codes.
- `python3 easyrt/tests/abi_check.py`: syscall numbers, error codes,
  invocation label table and kernel/easyrt shared ABI source.
- `bash easyrt/tests/base_linux_regress.sh` (base-linux mock): hello,
  boot_abi, ipc_notify, frame_vspace, safe_stage2 and arch_wrappers (all seL4
  invocation wrappers: TCB_CopyRegisters, CNode_CancelBadgedSends,
  ASIDControl_MakePool, Domain/SchedContext, x86 IOPort/IOPageTable,
  PageTable Map/Unmap, EPT/VCPU/VSpace cache, aarch64/riscv IRQ triggers).
- easyrt wrapper coverage: every invocation label in
  `abi/src/abi_invocation.rs` that has a kernel handler is wrapped in
  `easyrt::*` (issue #27 residual; `INV_ARMSMCCALL` has no capability in the
  reference configuration, `INV_INVALID` is never invoked).
- `easy-os-coreland/tests/run_qemu.sh`: coreland services on the real kernel
  (init manifest spawn, timer, multi-frame displayd arena, disk rootfs via
  fs-image -> store, capcheck); wrapped by `easy-os-coreland/tests/ctest`
  (`coreland_host` + `coreland_qemu`).
- ktest `vspace_map_missing_table_*` / `vspace_map_after_explicit_pagetable`:
  `Page_Map` FailedLookup MR layout and explicit PageTableMap on all arches.


## Known deviations to fix (tracked)

### issue #46 follow-ups: pointer / address-space alignment (status 2027-01-02)

Resolved in kernel `97a3ad8` + `cf95ac3` + `589a15b` + this commit:
- x86_64 layout constants / kernel mappings match seL4 pc99 x86_64
  (`PPTR_BASE=0xffffff8000000000`, `PPTR_TOP=0xffffffff80000000`,
  `KERNEL_ELF_BASE=0xffffffff80100000`, `KDEV_BASE=0xffffffffc0000000`; XD=0;
  KDEV 4 KiB `PCD|PWT|global|RW` PTEs; `copyGlobalMappings` copies
  PML4[510..511]).
- Object ids, `Entry.frame` and cap pointers are kernel pointers (pptr),
  encoded in caps with seL4 `field_ptr` semantics (48-bit value, bit 47
  sign-extended); hardware fields convert at the boundary (`va_to_pa`).
- `asid_map_t` uses seL4 x86_64 bf layout `(root48 << 16) | type` (0 none,
  1 vspace, 2 ept) with field_high sign extension; `deleteASID` clears only
  when type + root match.
- seL4 benchmark kernel-entry log (`BenchmarkSetLogBuffer/ResetLog/
  FinalizeLog/NullSyscall`) is implemented; ktest `tests/align.rs` proves
  fastpath Call/ReplyRecv hits (`is_fastpath=1`) and ASID reuse, and
  `tcb_vtable_root_valid_t` matches seL4 per-arch `isValidVTableRoot_fp`
  (riscv64: PAGE_TABLE cap + mapped).

Remaining tracked structural deviations (not behavioural / ABI-visible):
- **aarch64 direct map**: migrated to the seL4 high-half layout — the kernel
  is linked at `KERNEL_ELF_BASE` (`.boot` at physical `0x4000_0000`), `_start`
  builds the TTBR1 root (L0[511] -> L1: `L1[0]` -> 512 x 2 MiB Device blocks
  for the low 1 GiB MMIO, `L1[1..510]` 1 GiB Normal blocks, `L1[511]` -> L2
  with 2 MiB Normal blocks mapping `KERNEL_ELF_BASE` to the image), TTBR0 is
  the per-task user VSpace (no kernel mappings), `pa_to_va(pa) = PPTR_BASE +
  pa`, `va_to_pa`/`kimg_pa` handle the image window, and all platform MMIO
  (UART/GIC/GICH/GICV/SMMU) and DTB/ACPI reads go through `pa_to_va`.
- **riscv64 S-mode + direct map**: migrated to the seL4 model — the kernel
  runs in S-mode (M-mode boot shim in `.boot` at physical `0x80000000` opens
  PMP, delegates exceptions/interrupts, implements a minimal SBI for
  `set_timer`/`send_ipi`/`get_spec_version` via the CLINT and injects
  STIP/SSIP, builds the Sv39 root and `mret`s to the high-half S entry). The
  Sv39 root uses the seL4 layout: `PPTR_BASE = 0xffffffc000000000` direct map
  (L2[256..510] 1 GiB leaves), `KERNEL_ELF_BASE = PPTR_TOP = 0xffffffff80000000`
  (L2[510] aliasing L2[258], 2 MiB blocks covering 0x80000000..0xc0000000),
  `KDEV_BASE` L2[511] reserved; user VSpace roots copy the shared kernel half
  L2[256..512]. Platform MMIO (UART/PLIC/CLINT) and DTB/ACPI reads go through
  `pa_to_va`; PLIC uses the S-mode context (2*hart+1); traps use
  `stvec/sepc/sstatus/scause/stval/sret` with `sscratch` = 0 in S-mode and the
  kernel stack top in U-mode; `this_cpu()` is derived from the SP offset into
  `_kernel_stacks` (S-mode cannot read `mhartid`); `pptr_decode` sign-extends
  from bit 38 for Sv39.
- **object registries** (resolved): the EPT, I/O page-table,
  I/O-port and ASID-pool registries (`EPTS`, `IOPTS`, `IOPORT_REGS`,
  `ASID_POOLS`, `FRAMES`, `KERNEL_FRAMES`, `PAGETABLES`, `TCB_CTES`, `CNODES`,
  `CNODE_MAP`, `UNTYPEDS` and `TASKS_VEC`) are removed:
  * EPT/IOPT objects are self-describing (capability kind EptPml4/EptPdpt/
    EptPd/EptPt/IoPageTable; `asid_map_ept` stores the root pptr and
    `findEPTForASID` resolves it, as in seL4 `src/arch/x86/kernel/ept.c`;
    finalise uses the cap's own mapped ASID for `deleteEPTASID`);
  * IOPort is a pure capability (`cap_io_port_cap` carries first/last port,
    seL4 `src/arch/x86/object/ioport.c`); the kernel keeps only the
    `x86KSAllocatedIOPorts` bitmap, freed on final cap deletion;
  * ASID pools exist while their `x86KSASIDTable` slot is set; the pool
    object is the untyped page itself (boot pool in the kernel meta pool);
  * PageTable is the table page itself (pptr = page): on x86_64 the
    capability type carries the level (`page_table_cap`/`page_directory_cap`/
    `pdpt_cap`), on aarch64/riscv64 `lookupPTSlot` picks the level and
    `unmapPageTable` searches the tree by pointer (seL4 `src/arch/*/kernel/
    vspace.c`). `PAGETABLES`, `UntypedPageIndex` and the borrowed/freeable
    flags are gone; `free_user_space` relies on `in_boot_untyped` /
    `in_kernel_meta` ownership.
  * `KERNEL_FRAMES` and `TCB_CTES` are gone: Frame ownership is derived from
    PMM state (`is_kernel_frame`: RAM, not in any untyped, not kernel meta),
    and a TCB's embedded CTE table is a derived `CapTable` view validated
    against the TCB's in-object Entry (no heap-allocated descriptor list).
  * `CNODES`/`CNODE_MAP` are gone: a CNode is its cte_t[] array in its own
    untyped memory; the radix is carried by the capability and the kernel
    keeps only a derived `CapTable` view cache (validated/released on
    destroy), no descriptor map.
  * `TASKS_VEC` / `TASKS_PTR` / `TASKS_LEN` are gone: there is no scheduler
    task table. A thread handle is the kernel pointer (`tcb_t*`) of its TCB
    object's in-memory state (0 = idle/none, seL4 `tcb_t*`); thread iteration
    walks the live TCB objects (`tcb_states`), queue links (endpoint/ready/
    release) are 64-bit handles, a `WaitQ` is a single circular head pointer
    (Endpoint/NtfnState stay 16/32 bytes), ReplyState/ScState/NtfnState store
    `tcb_t*` handles, and `valid_tid` validates the handle through the state's
    own `tcb_self`/`tcb_obj` fields.
- **syscall.rs** has been split per object (`src/syscall/<object>.rs`:
  asid, cnode, domain, ept, ioport, irq, schedctx, tcb, untyped, vcpu,
  vspace — mirroring seL4 `src/object/*.c` + `src/arch/*/kernel/vspace.c`);
  the main file keeps `dispatch`/fastpath/`handle_*`/`Args` and is ~1.1k
  lines. The per-architecture invocation decoders (arch labels, IRQ/IOPort/
  EPT/VCPU/PageTable/VSpace decoding, frame map/unmap extras, cap type words,
  arch object sizes/retype, VMM/TLS hooks) live in
  `src/arch/<arch>/syscall.rs` (seL4 `src/arch/<arch>/object/*.c` +
  `src/arch/<arch>/kernel/vspace.c`) and are reached through the
  `crate::arch::arch_syscall` interface; `src/syscall/` and `src/object/`
  contain no `cfg(target_arch)` branches.

### Global untyped bookkeeping table (`UNTYPEDS`) — resolved

The kernel-global `UNTYPEDS: Vec<UntypedReg { base, size, device }>` table and
`object::untyped_register()` have been removed. An untyped is now only a
capability, as in seL4: `capPtr`/`capBlockSize`/`capFreeIndex`/`capIsDevice`,
with allocation state tracked by the capability plus MDB children
(`ensureNoChildren`, `resetUntypedCap`, `cteRevoke`).

VSpace teardown decides frame ownership without the table:
- frames inside RAM untypeds are covered by the boot untyped range list
  (`pmm::in_boot_untyped`, which keeps the boot untyped ranges that seL4 boot
  already produces; device untypeds are never returned to the PMM);
- `OwnedFrameIndex::build()` now only snapshots the live Frame registry
  (`object::frames()`) for kernel/boot-payload Frame objects, instead of
  reading `UNTYPEDS` + `frames()` + live Untyped entries;
- the unused `frame_is_owned()`/`frame_in_ranges()` helpers were deleted.
